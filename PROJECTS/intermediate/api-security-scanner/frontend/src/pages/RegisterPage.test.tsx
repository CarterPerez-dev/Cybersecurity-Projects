// ===========================
// ©AngelaMos | 2026
// RegisterPage.test.tsx
//
// Tests for the sign-up page, with the whole app around it
//
// Tests:
//   A refused sign-up keeps the form, and neither password is in localStorage
//   An address that only the backend refuses gets the reason of the backend
//   A field gets the same complaint when it is left and when the form is sent
//
// Connects to:
//   app.tsx - opens the app and answers its requests
//   RegisterForm.tsx, errors.ts, uiStore.ts - the code under test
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

const register = async (
  email: string,
  answer: () => ApiReply
): Promise<string> => {
  await openApp('/register', answer)
  await screen.findByRole('button', { name: 'Create Account' })
  fill('Email', email)
  fill('Password', PASSWORD)
  fill('Confirm Password', PASSWORD)
  press('Create Account')

  const alert = await screen.findByRole('alert')
  return alert.textContent
}

it('stores neither password of a refused registration', async () => {
  const reason = await register('me@example.com', () => ({
    status: 400,
    data: { detail: 'Email already registered' },
  }))

  expect(reason).toBe('Email already registered')
  expect(readField('Email')).toBe('me@example.com')
  expect(readField('Confirm Password')).toBe(PASSWORD)
  expect(JSON.stringify(localStorage)).toContain('me@example.com')
  expect(JSON.stringify(localStorage)).not.toContain(PASSWORD)
})

it('says what is wrong with an address the backend refuses', async () => {
  const reason = await register('me@homelab.local', refuseEmail)

  expect(reason).toBe(INVALID_EMAIL)
})

describe.each(WAYS_TO_CHECK_A_FIELD)('after %s', (_way, check) => {
  it.each([
    ['Email', '', 'Email is required'],
    ['Password', 'short', 'Password must be at least 8 characters'],
    ['Confirm Password', '', 'Please confirm your password'],
    ['Confirm Password', PASSWORD, 'Passwords do not match'],
  ])('a sign-up with the %s "%s" says "%s"', async (label, value, complaint) => {
    await openApp('/register', refuseEmail)
    await screen.findByRole('button', { name: 'Create Account' })
    fill(label, value)
    check(screen.getByLabelText(label))

    expect(readComplaint(label)).toBe(complaint)
  })
})
