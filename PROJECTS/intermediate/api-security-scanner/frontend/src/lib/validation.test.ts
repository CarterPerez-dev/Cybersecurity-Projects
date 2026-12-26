// ===========================
// ©AngelaMos | 2026
// validation.test.ts
// ===========================

import { afterEach, describe, expect, it, vi } from 'vitest'
import type * as Constants from '@/config/constants'
import { registerSchema } from './validation'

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
    ['listed', true],
    ['unlisted', false],
  ])('accepts a test type the constants list: %s', async (testType, accepted) => {
    vi.resetModules()
    vi.doMock('@/config/constants', async (importOriginal) => {
      const constants = await importOriginal<typeof Constants>()
      const types = { ...constants.SCAN_TEST_TYPES, NEW: 'listed' }
      return { ...constants, SCAN_TEST_TYPES: types }
    })
    const { scanSchema } = await import('./validation')

    const { success } = scanSchema.safeParse({
      targetUrl: 'https://api.example.com/users',
      testsToRun: ['idor', testType],
      maxRequests: 50,
    })

    expect(success).toBe(accepted)
  })
})
