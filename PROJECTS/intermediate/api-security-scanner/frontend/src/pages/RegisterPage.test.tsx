// ===========================
// ©AngelaMos | 2026
// RegisterPage.test.tsx
// ===========================
// @vitest-environment jsdom

import { screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import {
  type ApiReply,
  fill,
  INVALID_EMAIL,
  openApp,
  press,
  readField,
  refuseEmail,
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
