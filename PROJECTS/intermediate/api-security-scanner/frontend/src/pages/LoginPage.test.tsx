// ===========================
// ©AngelaMos | 2026
// LoginPage.test.tsx
//
// Tests for the login page, with the whole app around it
//
// Opening the app a second time stands for a reload: localStorage stays, and
// everything else begins anew.
//
// Tests:
//   A refused login shows the reason, or a text of its own if there is none
//   A field gets the same complaint when it is left and when the form is sent
//   The email survives a reload, and the password never gets into localStorage
//   A password that an older version has left there is removed
//
// Connects to:
//   app.tsx - opens the app and answers its requests
//   LoginForm.tsx, errors.ts, uiStore.ts - the code under test
// ===========================
// @vitest-environment jsdom

import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import {
  type ApiReply,
  fill,
  INVALID_EMAIL,
  openApp,
  press,
  readComplaint,
  readField,
  refuseEmail,
  WAYS_TO_CHECK_A_FIELD,
} from '@/testing/app'

const PASSWORD = 'Sup3rSecretPw'

const refuse = (): ApiReply => ({
  status: 401,
  data: { detail: 'Invalid email or password' },
})

const RATE_LIMIT = 'Rate limit exceeded: 20 per 1 minute'

const openLogin = async (answer = refuse): Promise<void> => {
  await openApp('/login', answer)
  await screen.findByRole('button', { name: 'Sign In' })
}

it.each<[string, () => ApiReply]>([
  [INVALID_EMAIL, refuseEmail],
  [RATE_LIMIT, () => ({ status: 429, data: { error: RATE_LIMIT } })],
  ['Login failed. Please try again.', () => ({ status: 502 })],
])('gives "%s" as the reason of a refused login', async (reason, answer) => {
  await openLogin(answer)
  fill('Email', 'me@homelab.local')
  fill('Password', PASSWORD)
  press('Sign In')

  const alert = await screen.findByRole('alert')
  expect(alert.textContent).toBe(reason)
})

describe.each(WAYS_TO_CHECK_A_FIELD)('after %s', (_way, check) => {
  it.each([
    ['Email', '', 'Email is required'],
    ['Email', 'me@example', 'Invalid email format'],
    ['Password', '', 'Password is required'],
  ])('a login with the %s "%s" says "%s"', async (label, value, complaint) => {
    await openLogin()
    fill(label, value)
    check(screen.getByLabelText(label))

    expect(readComplaint(label)).toBe(complaint)
  })
})

describe('password of a login', () => {
  it('is never stored, while the email survives a reload', async () => {
    await openLogin()
    fill('Email', 'me@example.com')
    fill('Password', PASSWORD)
    expect(JSON.stringify(localStorage)).not.toContain(PASSWORD)

    press('Sign In')
    await screen.findByText('Invalid email or password', { selector: 'div' })
    expect(readField('Password')).toBe(PASSWORD)
    expect(JSON.stringify(localStorage)).not.toContain(PASSWORD)

    await openLogin()
    expect(readField('Email')).toBe('me@example.com')
    expect(readField('Password')).toBe('')
  })

  it('is removed from the storage if it is already there', async () => {
    const login = {
      email: 'me@example.com',
      password: PASSWORD,
      expiresAt: Date.now() + 60_000,
    }
    localStorage.setItem(
      'ui-storage',
      JSON.stringify({ state: { loginForm: login }, version: 0 })
    )

    await openLogin()

    expect(JSON.stringify(localStorage)).not.toContain(PASSWORD)
    expect(readField('Password')).toBe('')
  })
})
