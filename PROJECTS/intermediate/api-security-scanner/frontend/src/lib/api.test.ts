// ===========================
// ©AngelaMos | 2026
// api.test.ts
//
// Tests what a 401 does to the stored login
//
// Tests:
//   A refused token ends the login and leads to the login page
//   A refused login or sign-up does neither
//
// Connects to:
//   api.ts - the interceptor under test
//   constants.ts - AUTH_ENDPOINTS, which are exempt
// ===========================
// @vitest-environment jsdom

import { afterEach, expect, it, vi } from 'vitest'
import { STORAGE_KEYS } from '@/config/constants'
import { logIn, openApp } from '@/testing/app'

const HERE = 'https://scanner.example.com/scans/1'

afterEach(() => {
  vi.unstubAllGlobals()
})

it.each([
  ['/scans/', null, '/login'],
  ['/scans/1', null, '/login'],
  ['/auth/login', 'token', HERE],
  ['/auth/register', 'token', HERE],
])('after a 401 from %s the token is %s', async (url, token, page) => {
  await openApp('/login', () => ({ status: 401 }))
  const { api } = await import('./api')
  vi.stubGlobal('location', { href: HERE })
  logIn()

  await expect(api.post(url)).rejects.toMatchObject({ status: 401 })

  expect(localStorage.getItem(STORAGE_KEYS.AUTH_TOKEN)).toBe(token)
  expect(window.location.href).toBe(page)
})
