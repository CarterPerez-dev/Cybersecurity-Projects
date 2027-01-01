// ===========================
// ©AngelaMos | 2026
// constants.test.ts
//
// Tests where the pages look for the API
//
// Tests:
//   API_BASE_URL - VITE_API_URL if it has a value, else /api, which is where
//     nginx has the backend
//
// Connects to:
//   constants.ts - loaded anew for every value
//   vite-env.d.ts - the type check of this file needs the variable to be optional
// ===========================

import { afterEach, expect, expectTypeOf, it, vi } from 'vitest'

afterEach(() => {
  vi.unstubAllEnvs()
})

it.each([
  [undefined, '/api'],
  ['', '/api'],
  ['http://localhost:44800', 'http://localhost:44800'],
])('with VITE_API_URL %j is %s', async (value, expected) => {
  vi.stubEnv('VITE_API_URL', value)
  vi.resetModules()
  const { API_BASE_URL } = await import('./constants')

  expect(API_BASE_URL).toBe(expected)
})

it('has no address in a build that was not given one', () => {
  expectTypeOf(import.meta.env.VITE_API_URL).toEqualTypeOf<string | undefined>()
})
