// ===================
// © AngelaMos | 2026
// errors.test.ts
//
// Tests for the text that a toast shows after a failed action
//
// The refusals go through transformAxiosError first, as they do in the client.
//
// Tests:
//   A reason from the server is named, or the first of several field errors
//   A 429 and a 500 get a general text
//   An unknown cause leaves only what has failed
//
// Connects to:
//   errors.ts - getErrorMessage and transformAxiosError
// ===================

import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { describe, expect, it } from 'vitest'
import { getErrorMessage, transformAxiosError } from './errors'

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
    const error = refusal(429, { error: 'Rate limit exceeded: 20 per 1 minute' })

    expect(getErrorMessage(error, FAILURE)).toMatch(/^Too many requests/)
  })

  it('does not repeat what a broken server says', () => {
    const error = refusal(500, 'Internal Server Error')

    expect(getErrorMessage(error, FAILURE)).toMatch(/^Something went wrong/)
  })

  it('is about the action when the cause is unknown', () => {
    expect(getErrorMessage(new Error('undefined'), FAILURE)).toBe(FAILURE)
  })
})
