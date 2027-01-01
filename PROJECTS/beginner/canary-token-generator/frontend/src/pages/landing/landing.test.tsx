// ===================
// ©AngelaMos | 2026
// landing.test.tsx
//
// Tests for the landing page, for the result and for the checks of the form
//
// Tests:
//   The result has a field for the trigger URL, but not for a mysql token
//   The note beside the button says what the server stores and who can read it
//   The Telegram fields refuse blanks
//   The webhook URL has to be http or https, and can be a private address
//
// Connects to:
//   index.tsx, result.tsx, form-state.ts - the code under test
//   copy.ts - has the texts of the page
//   client.ts - apiClient gets an adapter that answers without a server
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { apiClient, type CreateTokenResponse } from '@/api'
import { queryClient } from '@/core/api'
import { PAGE_COPY } from './copy'
import { INITIAL_FORM, validateForm } from './form-state'
import { Component as Landing } from './index'
import { ResultView } from './result'

const WEBBUG: CreateTokenResponse = {
  token: {
    id: 'abcdefghijkl',
    manage_id: '9b1d2c8a-1d23-4567-89ab-cdef01234567',
    type: 'webbug',
    memo: 'wiki page',
    filename: null,
    alert_channel: 'telegram',
    created_at: '2026-12-23T06:00:00Z',
    trigger_count: 0,
    last_triggered: null,
    enabled: true,
    trigger_url: 'https://canary.example.com/c/abcdefghijkl',
    manage_url: 'https://canary.example.com/m/9b1d2c8a',
  },
  artifact: { kind: 'url', url: 'https://canary.example.com/c/abcdefghijkl' },
}

const CONNECTION = 'mysql://canary_abcdefghijkl@db.example.com:33606/internal_db'

const MYSQL: CreateTokenResponse = {
  token: { ...WEBBUG.token, type: 'mysql', trigger_url: '' },
  artifact: { kind: 'connection_string', connection_string: CONNECTION },
}

let root: Root

const page = (): string => document.body.textContent ?? ''

const eventually = (check: () => void): Promise<void> =>
  vi.waitFor(check, { timeout: 4000 })

async function issue(data: CreateTokenResponse): Promise<void> {
  root.render(
    <MemoryRouter>
      <ResultView data={data} onAnother={() => undefined} filenameFallback="" />
    </MemoryRouter>
  )
  await eventually(() => expect(page()).toContain(data.token.manage_url))
}

beforeEach(() => {
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
})

describe('an issued token', () => {
  it('shows the trigger URL of a type that fires over HTTP', async () => {
    await issue(WEBBUG)

    expect(document.querySelector('[aria-label="Copy TRIGGER"]')).not.toBeNull()
  })

  it('shows only the connection string of a MySQL token', async () => {
    await issue(MYSQL)

    expect(page()).toContain(CONNECTION)
    expect(document.querySelector('[aria-label="Copy TRIGGER"]')).toBeNull()
  })
})

describe('the note beside the submit button', () => {
  it('says what the server stores and who can read it', async () => {
    apiClient.defaults.adapter = async (config) => ({
      data: { success: true, data: [] },
      status: 200,
      statusText: '',
      headers: {},
      config,
    })
    root.render(
      <QueryClientProvider client={queryClient}>
        <Landing />
      </QueryClientProvider>
    )
    await eventually(() => expect(page()).toContain(PAGE_COPY.SUBMIT_LABEL))

    expect(page()).toContain('stores your alert channel details and every hit')
    expect(page()).toContain('Whoever runs it can read them')
  })
})

describe('the Telegram fields', () => {
  const FILLED = {
    ...INITIAL_FORM,
    type: 'webbug',
    telegramBot: '123456789:ABCdef',
    telegramChat: '-1001234567890',
  } as const

  it('are accepted when both hold a value', () => {
    expect(validateForm(FILLED).ok).toBe(true)
  })

  it.each([
    ['telegramBot', 'telegram_bot'],
    ['telegramChat', 'telegram_chat'],
  ])('refuse a %s of blanks', (field, key) => {
    const { ok, errors } = validateForm({ ...FILLED, [field]: ' \t' })

    expect(ok).toBe(false)
    expect(Object.keys(errors)).toEqual([key])
  })
})

describe('the webhook URL field', () => {
  const errorFor = (webhookUrl: string): string | undefined =>
    validateForm({
      ...INITIAL_FORM,
      type: 'webbug',
      alertChannel: 'webhook',
      webhookUrl,
    }).errors.webhook_url

  it.each(['ftp://hooks.example.com/x', 'htps://hooks.example.com/x'])(
    'refuses %s, which the server cannot post to',
    (url) => {
      expect(errorFor(url)).toBeDefined()
    }
  )

  it.each([
    'https://hooks.example.com/x',
    'http://192.168.1.50:5678/webhook/canary',
  ])('accepts %s', (url) => {
    expect(errorFor(url)).toBeUndefined()
  })
})
