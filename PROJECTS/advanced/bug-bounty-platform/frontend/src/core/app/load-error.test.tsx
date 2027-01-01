// ===================
// © AngelaMos | 2026
// load-error.test.tsx
//
// Tests for what a page says in place of something that could not be loaded
//
// The errors come out of the real client, which gets the answer of each test.
// The pages themselves are tested with the answers that are not asked again by
// themselves, because the pauses between the attempts add up to seven seconds.
//
// Tests:
//   Nothing is there after a 404, nor after a 422 for an address like no other
//   Everything else is a failure with a reason, and with a way to try again
//   The sentence of the backend is shown while its database does not answer
//
// Connects to:
//   load-error.tsx, errors.ts - under test
//   testing/app.tsx - serve answers in place of the backend
// ===================
// @vitest-environment jsdom

import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { API_ENDPOINTS, HTTP_STATUS } from '@/config'
import { apiClient } from '@/core/api'
import { serve } from '@/testing/app'
import { LoadError } from './load-error'

const NO_DATABASE = 'The database does not answer, please try again later'

const show = async (status: number, data: unknown): Promise<() => unknown> => {
  const retry = vi.fn()
  serve(() => ({ status, data }))
  const error = await apiClient
    .get(API_ENDPOINTS.PROGRAMS.LIST)
    .catch((reason: unknown) => reason)
  render(<LoadError subject="program" error={error} onRetry={retry} />)
  return retry
}

describe('something that could not be loaded', () => {
  it.each([
    [HTTP_STATUS.NOT_FOUND, { detail: "Program with id 'acme' not found" }],
    [
      HTTP_STATUS.UNPROCESSABLE,
      { detail: [{ msg: 'String should match pattern', type: 'string' }] },
    ],
  ])('does not exist after a %i', async (status, data) => {
    await show(status, data)

    expect(screen.getByRole('alert').textContent).toBe('Program not found')
    expect(screen.queryByRole('button')).toBeNull()
  })

  it.each([
    [HTTP_STATUS.UNAVAILABLE, { detail: NO_DATABASE }, NO_DATABASE],
    [
      HTTP_STATUS.UNAVAILABLE,
      '<html>503 Service Temporarily Unavailable</html>',
      'Something went wrong on our end. Please try again later.',
    ],
    [
      HTTP_STATUS.INTERNAL_SERVER,
      { detail: 'Internal server error' },
      'Something went wrong on our end. Please try again later.',
    ],
    [
      HTTP_STATUS.TOO_MANY_REQUESTS,
      { detail: 'Rate limit exceeded: 100 per 1 minute' },
      'Too many requests. Please wait a moment and try again.',
    ],
  ])('can be tried again after a %i with %j', async (status, data, reason) => {
    const retry = await show(status, data)

    expect(screen.getByText('Failed to load program')).toBeDefined()
    expect(screen.getByText(reason)).toBeDefined()
    fireEvent.click(screen.getByRole('button', { name: 'Try Again' }))
    expect(retry).toHaveBeenCalledOnce()
  })
})
