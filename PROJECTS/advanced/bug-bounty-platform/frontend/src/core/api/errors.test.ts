// ===================
// © AngelaMos | 2026
// errors.test.ts
//
// Tests for the text that a toast shows after a failed action, and for what the
// failure says about the change
//
// The refusals go through transformAxiosError first, as they do in the client.
//
// Tests:
//   A reason from the server is named, or the first of several field errors
//   So is a database that does not answer, for which the server is not to blame
//   A 429 gets a general text, and so does a server or a proxy that is broken
//   An unknown cause leaves only what has failed
//   Only a status from 400 to 499 proves that the change was not stored
//
// Connects to:
//   errors.ts - getErrorMessage, isRefusal and transformAxiosError
// ===================

import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { describe, expect, it } from 'vitest'
import { getErrorMessage, isRefusal, transformAxiosError } from './errors'

const FAILURE = 'Failed to save'

const refusal = (status: number, data: unknown): Error => {
  const config = {} as InternalAxiosRequestConfig
  return transformAxiosError(
    new AxiosError('refused', undefined, config, null, {
      config,
      status,
      data,
      statusText: '',
      headers: {},
    })
  )
}

describe('error message', () => {
  it('names the reason the server gives', () => {
    const error = refusal(422, { detail: 'Current password is incorrect' })

    expect(getErrorMessage(error, FAILURE)).toBe(
      'Failed to save: Current password is incorrect'
    )
  })

  it('names the first field error of a rejected form', () => {
    const error = refusal(422, {
      detail: [
        { msg: 'Input should be less than or equal to 10', type: 'too_big' },
        { msg: 'Field required', type: 'missing' },
      ],
    })

    expect(getErrorMessage(error, FAILURE)).toBe(
      'Failed to save: Input should be less than or equal to 10'
    )
  })

  it('says to wait after too many requests', () => {
    const error = refusal(429, {
      detail: 'Rate limit exceeded: 20 per 1 minute',
      type: 'RateLimitExceeded',
    })

    expect(getErrorMessage(error, FAILURE)).toMatch(/^Too many requests/)
  })

  it('names what the server cannot reach, and when to try again', () => {
    const error = refusal(503, {
      detail: 'The database does not answer, please try again later',
      type: 'DatabaseUnavailable',
    })

    expect(getErrorMessage(error, FAILURE)).toBe(
      'Failed to save: The database does not answer, please try again later'
    )
  })

  it.each([
    [500, { detail: 'Internal server error', type: 'InternalServerError' }],
    [502, '<html>502 Bad Gateway</html>'],
    [503, '<html>503 Service Temporarily Unavailable</html>'],
    [504, '<html>504 Gateway Time-out</html>'],
  ])('does not repeat what a broken server says with a %i', (status, data) => {
    const error = refusal(status, data)

    expect(getErrorMessage(error, FAILURE)).toMatch(/^Something went wrong/)
  })

  it('is about the action when the cause is unknown', () => {
    expect(getErrorMessage(new Error('undefined'), FAILURE)).toBe(FAILURE)
  })
})

describe('change that has failed', () => {
  it.each([400, 409, 422, 499])('is not stored after a %i', (status) => {
    expect(isRefusal(refusal(status, null))).toBe(true)
  })

  it.each([500, 503, 504])('may be stored after a %i', (status) => {
    expect(isRefusal(refusal(status, null))).toBe(false)
  })

  it('may be stored if there is no answer', () => {
    const error = transformAxiosError(new AxiosError('Network Error'))

    expect(isRefusal(error)).toBe(false)
  })
})
