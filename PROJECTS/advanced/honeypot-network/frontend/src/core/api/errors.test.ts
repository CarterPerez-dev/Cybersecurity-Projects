// ===================
// ©AngelaMos | 2026
// errors.test.ts
//
// Tests for the sentence a visitor reads when a request fails
//
// Connects to:
//   errors.ts - turns the answer of the server into that sentence
// ===================

import { AxiosError, type AxiosResponse } from 'axios'
import { expect, test } from 'vitest'
import { transformAxiosError } from './errors'

function failure(status?: number): AxiosError {
  const response = status && ({ status, data: {} } as AxiosResponse)
  return new AxiosError(
    'failed',
    undefined,
    undefined,
    undefined,
    response || undefined
  )
}

test.each([
  [undefined, 'Unable to connect. Please check your connection.'],
  [400, 'Please check your input and try again.'],
  [404, 'The requested resource was not found.'],
  [429, 'Too many requests. Please wait and try again.'],
  [500, 'Something went wrong. Please try again later.'],
  [502, 'Something went wrong. Please try again later.'],
  [
    503,
    'The database does not answer right now. The page tries again by itself.',
  ],
  [504, 'Something went wrong. Please try again later.'],
  [418, 'An unexpected error occurred. Please try again.'],
])('status %s says what is wrong', (status, sentence) => {
  expect(transformAxiosError(failure(status)).getUserMessage()).toBe(sentence)
})
