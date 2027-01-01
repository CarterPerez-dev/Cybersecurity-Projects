// ===========================
// ©AngelaMos | 2026
// validation.test.ts
//
// Tests for the longest password, and for the target and test types of a scan
//
// The last test loads validation.ts again with one more test type in the
// constants. With the real ones alone, a second list in the schema would pass.
//
// Tests:
//   registerSchema - 72 bytes are the maximum, however many characters they are
//   scanSchema - a target has to be http or https, on any host
//   scanSchema - accepts a test type as soon as constants.ts has it
//
// Connects to:
//   validation.ts - the schemas under test
//   constants.ts - replaced by a copy with one more test type
// ===========================

import { afterEach, describe, expect, it, vi } from 'vitest'
import type * as Constants from '@/config/constants'
import { registerSchema, scanSchema } from './validation'

const isAccepted = (password: string): boolean =>
  registerSchema.safeParse({
    email: 'owner@example.com',
    password,
    confirmPassword: password,
  }).success

describe('registerSchema', () => {
  it.each([
    ['8 characters', 'Abcdefg1'],
    ['72 bytes', `Aa1${'x'.repeat(69)}`],
  ])('accepts a password of %s', (_size, password) => {
    expect(isAccepted(password)).toBe(true)
  })

  it.each([
    ['73 bytes', `Aa1${'x'.repeat(70)}`],
    ['38 characters in 73 bytes', `Aa1${'é'.repeat(35)}`],
  ])('refuses a password of %s', (_size, password) => {
    expect(isAccepted(password)).toBe(false)
  })
})

describe('scanSchema', () => {
  afterEach(() => {
    vi.doUnmock('@/config/constants')
    vi.resetModules()
  })

  it.each([
    ['https://api.example.com/users?page=2', true],
    ['HTTP://localhost:44800/scans/', true],
    ['http://192.168.1.20:8000', true],
    ['http://[::1]:8000/', true],
    ['ftp://api.example.com/', false],
    ['mailto:owner@example.com', false],
    ['javascript:alert(1)', false],
    ['http:api.example.com', false],
    ['api.example.com', false],
  ])('takes %s as a target: %s', (targetUrl, accepted) => {
    const { success } = scanSchema.safeParse({
      targetUrl,
      testsToRun: ['idor'],
      maxRequests: 50,
    })

    expect(success).toBe(accepted)
  })

  it.each([
    ['listed', true],
    ['unlisted', false],
  ])('accepts a test type the constants list: %s', async (testType, accepted) => {
    vi.resetModules()
    vi.doMock('@/config/constants', async (importOriginal) => {
      const constants = await importOriginal<typeof Constants>()
      const types = { ...constants.SCAN_TEST_TYPES, NEW: 'listed' }
      return { ...constants, SCAN_TEST_TYPES: types }
    })
    const reloaded = await import('./validation')

    const { success } = reloaded.scanSchema.safeParse({
      targetUrl: 'https://api.example.com/users',
      testsToRun: ['idor', testType],
      maxRequests: 50,
    })

    expect(success).toBe(accepted)
  })
})
