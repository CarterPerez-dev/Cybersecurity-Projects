// ===========================
// ©AngelaMos | 2026
// errors.test.ts
//
// Tests for the reason that describeApiError() finds in a failed request
//
// The answers have the shapes of FastAPI, of slowapi, and of a proxy that does
// not reach the backend.
//
// Tests:
//   The reason is found as a text, in a list of fields, and after a rate limit
//   An answer without a readable reason leads to the fallback
//   So does a request without an answer, and an error that is not from Axios
//
// Connects to:
//   errors.ts - the code under test
// ===========================

import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { describe, expect, it } from 'vitest'
import { describeApiError } from '@/lib/errors'

const FALLBACK = 'Login failed. Please try again.'

const refusal = (data: unknown): AxiosError =>
  new AxiosError('refused', undefined, undefined, null, {
    config: {} as InternalAxiosRequestConfig,
    status: 400,
    statusText: '',
    headers: {},
    data,
  })

describe('describeApiError', () => {
  it.each([
    [
      'a text',
      { detail: 'Email already registered' },
      'Email already registered',
    ],
    [
      'one invalid field',
      { detail: [{ loc: ['body', 'email'], msg: 'value is not an email' }] },
      'value is not an email',
    ],
    [
      'several invalid fields',
      { detail: [{ msg: 'value is not an email' }, { msg: 'Field required' }] },
      'value is not an email. Field required',
    ],
    [
      'a rule of the backend',
      { detail: [{ msg: 'Value error, Password must contain a number' }] },
      'Password must contain a number',
    ],
    [
      'a rate limit',
      { error: 'Rate limit exceeded: 20 per 1 minute' },
      'Rate limit exceeded: 20 per 1 minute',
    ],
  ])('reads %s', (_name, data, message) => {
    expect(describeApiError(refusal(data), FALLBACK)).toBe(message)
  })

  it.each([
    ['an empty text', { detail: '' }],
    ['an empty list', { detail: [] }],
    ['a list without messages', { detail: [{ loc: ['body'] }, null, 7] }],
    ['an object', { detail: { msg: 'nested' } }],
    ['an error page', '<html>502 Bad Gateway</html>'],
    ['nothing', null],
  ])('uses the fallback for %s', (_name, data) => {
    expect(describeApiError(refusal(data), FALLBACK)).toBe(FALLBACK)
  })

  it('uses the fallback without an answer from the API', () => {
    const offline = new AxiosError('Network Error')

    expect(describeApiError(offline, FALLBACK)).toBe(FALLBACK)
    expect(describeApiError(new Error('bug'), FALLBACK)).toBe(FALLBACK)
    expect(describeApiError(undefined, FALLBACK)).toBe(FALLBACK)
  })
})
