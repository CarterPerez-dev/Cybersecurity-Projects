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
// to show up by itself, because a retrain takes minutes. Only
// one can run at a time, and somebody else can start it. The
// page has to show that one like its own. The
// proxy in front of the API adds the API key to requests that
// carry DASHBOARD_HEADERS, and without the key all of them
// are refused. Connects to pages/models, testing/api, config
// ===================
// @vitest-environment jsdom

import { act, cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { toast } from 'sonner'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { ActiveModel, RetrainJob } from '@/api/types'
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
  last_retrain: RetrainJob | null = null,
  active_models: ActiveModel[] = []
): Answer => ({
  status: 200,
  data: {
    models_loaded,
    detection_mode: models_loaded ? 'hybrid' : 'rules',
    active_models,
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

const canRetrain = (): boolean =>
  !screen.getByRole<HTMLButtonElement>('button', { name: /^Retrain/ }).disabled

afterEach(() => {
  cleanup()
  queryClient.clear()
  toast.dismiss()
  vi.useRealTimers()
})

describe('models page', () => {
  it('has a card with the record of each model', async () => {
    const autoencoder: ActiveModel = {
      model_type: 'autoencoder',
      version: '9f8e7d6c',
      training_samples: 850,
      metrics: { f1: 0.98765, trained_by: 'vigil' },
      threshold: 1.23456,
    }
    const forest = {
      ...autoencoder,
      model_type: 'random_forest',
      threshold: null,
    }
    serve(() => status(true, null, [autoencoder, forest]))
    renderPage(Models)

    const cardOf = (name: string): string | null | undefined =>
      screen.getByText(name).parentElement?.parentElement?.textContent
    await screen.findByText('autoencoder')
    expect(cardOf('autoencoder')).toBe(
      'autoencoderv9f8e7d6cTraining Samples850Threshold1.2346On requests held out of trainingf10.9877'
    )
    expect(cardOf('random_forest')).not.toContain('Threshold')
  })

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
    expect(canRetrain()).toBe(job.state !== 'running')
  })

  it('starts one retrain, however often the button is pressed', async () => {
    let job: RetrainJob | null = null
    const requests = serve((url) => {
      if (url !== API_ENDPOINTS.MODELS.RETRAIN) return status(true, job)
      job = JOB
      return { status: 202, data: { status: 'accepted', job_id: JOB.job_id } }
    })
    renderPage(Models)
    const button = await screen.findByRole('button', { name: 'Retrain Models' })

    fireEvent.click(button)
    await waitFor(() => expect(canRetrain()).toBe(false))
    fireEvent.click(button)

    expect(await screen.findByText(/^Training new models/)).toBeDefined()
    expect(canRetrain()).toBe(false)
    expect(requests.filter(({ method }) => method === 'post')).toHaveLength(1)
    expect(toast.getToasts()).toMatchObject([
      { type: 'success', title: 'Retraining started' },
    ])
  })

  it('offers no second retrain while it asks about the first', async () => {
    vi.useFakeTimers()
    let answer: Answer | Promise<Answer> = status(true)
    serve((url) => {
      if (url !== API_ENDPOINTS.MODELS.RETRAIN) return answer
      answer = new Promise(() => {})
      return { status: 202, data: { status: 'accepted', job_id: JOB.job_id } }
    })
    renderPage(Models)
    await wait(A_MOMENT_MS)

    fireEvent.click(screen.getByRole('button', { name: 'Retrain Models' }))
    await wait(A_MOMENT_MS)

    expect(toast.getToasts()).toHaveLength(1)
    expect(canRetrain()).toBe(false)
  })

  it('shows the retrain that is in the way of a second one', async () => {
    let job: RetrainJob | null = null
    serve((url) =>
      url === API_ENDPOINTS.MODELS.RETRAIN
        ? { status: 409, data: { status: 'conflict', job_id: JOB.job_id } }
        : status(true, job)
    )
    renderPage(Models)
    const button = await screen.findByRole('button', { name: 'Retrain Models' })

    job = JOB
    fireEvent.click(button)

    expect(await screen.findByText(/^Training new models/)).toBeDefined()
    expect(canRetrain()).toBe(false)
    expect(toast.getToasts()).toMatchObject([
      { type: 'error', title: 'A retrain is already running.' },
    ])
  })

  it('notices a retrain that was started elsewhere', async () => {
    vi.useFakeTimers()
    let job: RetrainJob | null = null
    serve(() => status(true, job))
    renderPage(Models)
    await wait(A_MOMENT_MS)
    expect(canRetrain()).toBe(true)

    job = JOB
    await wait(QUERY_CONFIG.STALE_TIME.FREQUENT)

    expect(screen.getByRole('status').textContent).toMatch(/^Training new models/)
    expect(canRetrain()).toBe(false)
  })

  it('says once why a retrain cannot start while the database is away', async () => {
    vi.useFakeTimers()
    let answer = status(true)
    const requests = serve(() => answer)
    renderPage(Models)
    await wait(A_MOMENT_MS)

    answer = { status: 503, data: { detail: 'The database cannot be reached' } }
    fireEvent.click(screen.getByRole('button', { name: 'Retrain Models' }))
    await wait(A_MOMENT_MS)

    expect(requests.map(({ method }) => method)).toEqual(['get', 'post', 'get'])
    expect(toast.getToasts()).toMatchObject([
      {
        type: 'error',
        title:
          'The backend cannot answer right now. The database cannot be reached',
      },
    ])
    expect(canRetrain()).toBe(true)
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
