// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests that the models page says whether models are in use,
// and that a retrain can be started and followed on it
//
// The models come from files and their training records from
// the database, so either can be missing. The outcome of the
// last retrain has to tell whether anything changed, and has
// to show up by itself, because a retrain takes minutes. The
// proxy in front of the API adds the API key to requests that
// carry DASHBOARD_HEADERS, and without the key all of them
// are refused. Connects to pages/models, testing/api, config
// ===================
// @vitest-environment jsdom

import { act, cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { RetrainJob } from '@/api/types'
import { API_ENDPOINTS, DASHBOARD_HEADERS, QUERY_CONFIG } from '@/config'
import { queryClient } from '@/core/api'
import { type Answer, renderPage, serve } from '@/testing/api'
import { Component as Models } from '.'

const A_MOMENT_MS = 100

const JOB: RetrainJob = {
  job_id: 'a',
  state: 'running',
  passed_gates: null,
  error: null,
}

const status = (
  models_loaded: boolean,
  last_retrain: RetrainJob | null = null
): Answer => ({
  status: 200,
  data: {
    models_loaded,
    detection_mode: models_loaded ? 'hybrid' : 'rules',
    active_models: [],
    last_retrain,
  },
})

const openPage = async (
  models_loaded: boolean,
  last_retrain: RetrainJob | null = null
): Promise<void> => {
  serve(() => status(models_loaded, last_retrain))
  renderPage(Models)
  await screen.findByText(models_loaded ? /^Models Loaded/ : /^Models Not Loaded/)
}

const wait = (milliseconds: number): Promise<void> =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(milliseconds)
  })

afterEach(() => {
  cleanup()
  queryClient.clear()
  vi.useRealTimers()
})

describe('models page', () => {
  it('asks for a first training when there are no models', async () => {
    await openPage(false)

    expect(screen.getByText(/^No trained models found/)).toBeDefined()
  })

  it('does not deny models that are loaded without a record', async () => {
    await openPage(true)

    expect(screen.getByText(/no training record/)).toBeDefined()
    expect(screen.queryByText(/^No trained models found/)).toBeNull()
  })

  it.each([
    [
      { state: 'running', passed_gates: null, error: null },
      /^Training new models/,
    ],
    [
      { state: 'succeeded', passed_gates: true, error: null },
      /Restart the backend to use the new models/,
    ],
    [
      { state: 'succeeded', passed_gates: false, error: null },
      /failed the quality gates. The old ones stay in use/,
    ],
    [
      { state: 'failed', passed_gates: null, error: 'OSError: disk full' },
      /^Last retrain failed: OSError: disk full/,
    ],
  ] as const)('explains the retrain %o', async (job, text) => {
    await openPage(true, { job_id: 'a', ...job })

    expect(screen.getByRole('status').textContent).toMatch(text)
  })

  it('shows how a retrain ended without being reloaded', async () => {
    vi.useFakeTimers()
    let job = JOB
    const requests = serve(() => status(true, job))
    renderPage(Models)
    await wait(A_MOMENT_MS)
    expect(screen.getByRole('status').textContent).toMatch(/^Training new models/)

    job = { ...JOB, state: 'succeeded', passed_gates: true }
    await wait(QUERY_CONFIG.POLL_INTERVAL.RETRAIN + A_MOMENT_MS)
    expect(screen.getByRole('status').textContent).toMatch(
      /^Last retrain finished/
    )

    await wait(QUERY_CONFIG.POLL_INTERVAL.RETRAIN * 3)
    expect(requests).toHaveLength(2)
  })

  it('marks its requests for the proxy that adds the API key', async () => {
    const requests = serve((url) =>
      url === API_ENDPOINTS.MODELS.RETRAIN
        ? { status: 202, data: { status: 'accepted', job_id: JOB.job_id } }
        : status(true)
    )
    renderPage(Models)
    fireEvent.click(await screen.findByRole('button', { name: 'Retrain Models' }))

    await waitFor(() =>
      expect(requests.map(({ method }) => method)).toContain('post')
    )
    for (const { headers } of requests) {
      expect(headers.toJSON()).toMatchObject(DASHBOARD_HEADERS)
    }
  })
})
