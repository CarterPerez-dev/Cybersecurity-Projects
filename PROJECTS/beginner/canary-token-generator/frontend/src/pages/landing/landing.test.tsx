// ===================
// ©AngelaMos | 2026
// landing.test.tsx
//
// Tests for the landing page, for the result and for the checks of the form
//
// Tests:
//   The result has a field for the trigger URL, but not for a mysql token
//   A file that can be read is never called unreadable, not even for a moment
//   The note beside the button says what the server stores and who can read it
//   The types can be asked for again if they did not come
//   A type that cannot be made says why, and nobody can choose it
//   The form refuses what cannot work, and says so at the field
//   It sends the settings of the chosen type and no others
//   What the backend refuses stands at the field, or else at the button, and the
//     detail is in the console
//   The human check starts again if the backend has refused it, and only then
//
// Connects to:
//   index.tsx, type-picker.tsx, result.tsx, form-state.ts - the code under test
//   copy.ts - has the texts of the page
//   client.ts - apiClient gets an adapter that answers without a server
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import {
  AxiosError,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { toast } from 'sonner'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  apiClient,
  type CreateTokenResponse,
  type TokenType,
  tokenTypeSchema,
} from '@/api'
import { queryClient } from '@/core/api'
import { PAGE_COPY, TOKEN_BLURB } from './copy'
import {
  buildPayload,
  type FormState,
  INITIAL_FORM,
  validateForm,
} from './form-state'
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

const TYPES = tokenTypeSchema.options.map((type) => ({
  type,
  name: `the ${type}`,
  description: '',
  artifact_kind: 'url',
  enabled: true,
}))

const FILLED: FormState = {
  ...INITIAL_FORM,
  type: 'webbug',
  telegramBot: '123456789:ABCdef',
  telegramChat: '-1001234567890',
}

let root: Root

const page = (): string => document.body.textContent ?? ''

const eventually = (check: () => void): Promise<void> =>
  vi.waitFor(check, { timeout: 4000 })

function find<E extends HTMLElement>(selector: string): E {
  const element = document.querySelector<E>(selector)
  if (element === null) {
    throw new Error(`there is no ${selector}`)
  }
  return element
}

function fill(name: string, value: string): void {
  const field = find<HTMLInputElement>(`[name="${name}"]`)
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(field),
    'value'
  )?.set?.call(field, value)
  field.dispatchEvent(new Event('input', { bubbles: true }))
}

const errorBelow = (name: string): string =>
  find(`[name="${name}"]`).parentElement?.querySelector('[role="alert"]')
    ?.textContent ?? ''

const answer = (
  config: InternalAxiosRequestConfig,
  status: number,
  data: unknown
): AxiosResponse => ({ data, status, statusText: '', headers: {}, config })

function answerPosts(status: number, body: unknown): void {
  apiClient.defaults.adapter = async (config) => {
    if (config.method === 'get') {
      return answer(config, 200, { success: true, data: TYPES })
    }
    throw new AxiosError(
      `Request failed with status code ${status}`,
      undefined,
      config,
      null,
      answer(config, status, body)
    )
  }
}

async function issue(data: CreateTokenResponse): Promise<void> {
  root.render(
    <MemoryRouter>
      <ResultView data={data} onAnother={() => undefined} filenameFallback="" />
    </MemoryRouter>
  )
  await eventually(() => expect(page()).toContain(data.token.manage_url))
}

async function openForm(): Promise<void> {
  root.render(
    <QueryClientProvider client={queryClient}>
      <Landing />
    </QueryClientProvider>
  )
  await eventually(() => expect(page()).toContain(PAGE_COPY.SUBMIT_LABEL))
}

async function openFormFor(type: TokenType): Promise<void> {
  await openForm()
  await eventually(() => expect(page()).toContain(`the ${type}`))
  find(`[name="token-type"][value="${type}"]`).click()
  await eventually(() =>
    expect(find(`[value="${type}"]`)).toHaveProperty('checked', true)
  )
  fill('telegram_bot', FILLED.telegramBot)
  fill('telegram_chat', FILLED.telegramChat)
}

const submit = (): void => find('[type="submit"]').click()

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  queryClient.clear()
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  toast.dismiss()
  root.unmount()
  document.body.replaceChildren()
  delete window.turnstile
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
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

describe('the file of an issued token', () => {
  const UNREADABLE = 'artifact unreadable'

  const withContent = (content_b64: string): CreateTokenResponse => ({
    token: { ...WEBBUG.token, type: 'docx' },
    artifact: { kind: 'file', filename: 'Document.docx', content_b64 },
  })

  it('is offered without a word about an error in between', async () => {
    const seen: string[] = []
    const observer = new MutationObserver(() => seen.push(page()))
    observer.observe(document.body, { childList: true, subtree: true })

    await issue(withContent(btoa('PK')))
    await eventually(() => find('a[download="Document.docx"][href^="blob:"]'))
    observer.disconnect()

    expect(seen.length).toBeGreaterThan(0)
    expect(seen.filter((text) => text.includes(UNREADABLE))).toEqual([])
  })

  it.each(['', '%%%'])('is unreadable if its content is "%s"', async (raw) => {
    await issue(withContent(raw))

    expect(page()).toContain(UNREADABLE)
    expect(document.querySelector('a[download]')).toBeNull()
  })
})

describe('the note beside the submit button', () => {
  it('says what the server stores and who can read it', async () => {
    answerPosts(500, '')
    await openForm()

    expect(page()).toContain('stores your alert channel details and every hit')
    expect(page()).toContain('Whoever runs it can read them')
  })
})

describe('the species catalog', () => {
  it('can be asked for again when it did not come', async () => {
    apiClient.defaults.adapter = async (config) =>
      answer(config, 200, { success: true, data: [{ type: 'webbug' }] })
    await openForm()
    await eventually(() => expect(page()).toContain(PAGE_COPY.CATALOG_ERROR))

    answerPosts(500, '')
    find('main button:not([type="submit"])').click()

    await eventually(() => expect(page()).toContain('the webbug'))
    expect(page()).not.toContain(PAGE_COPY.CATALOG_ERROR)
  })

  it('says why a type cannot be made, and lets nobody choose it', async () => {
    const reason = 'there is no room for the address'
    apiClient.defaults.adapter = async (config) =>
      answer(config, 200, {
        success: true,
        data: TYPES.map((offered) =>
          offered.type === 'pdf'
            ? { ...offered, enabled: false, disabled_reason: reason }
            : offered
        ),
      })
    await openForm()
    await eventually(() => expect(page()).toContain(reason))

    for (const { type } of TYPES) {
      const choice = find<HTMLInputElement>(`[value="${type}"]`)
      const card = choice.closest('label')?.textContent ?? ''
      const refused = type === 'pdf'
      expect(choice.disabled).toBe(refused)
      expect(card.includes('disabled')).toBe(refused)
      expect(card.includes(TOKEN_BLURB[type])).toBe(!refused)
    }
  })
})

describe('the Telegram fields', () => {
  it('are accepted when both hold a value', () => {
    expect(validateForm(FILLED).errors).toEqual({})
  })

  it.each([
    ['telegramBot', 'telegram_bot'],
    ['telegramChat', 'telegram_chat'],
  ])('refuse a %s of blanks', (field, key) => {
    const { payload, errors } = validateForm({ ...FILLED, [field]: ' \t' })

    expect(payload).toBeNull()
    expect(Object.keys(errors)).toEqual([key])
  })
})

describe('an address in the form', () => {
  const webhook = (webhookUrl: string): FormState => ({
    ...INITIAL_FORM,
    type: 'webbug',
    alertChannel: 'webhook',
    webhookUrl,
  })
  const redirect = (slowredirectDestination: string): FormState => ({
    ...FILLED,
    type: 'slowredirect',
    slowredirectDestination,
  })

  describe.each([
    ['of a webhook', webhook, 'webhook_url'],
    ['to redirect to', redirect, 'metadata.destination_url'],
  ])('%s', (_, form, key) => {
    it.each([
      '',
      'example.com/x',
      'ftp://example.com/x',
      'htps://example.com/x',
      'javascript:alert(1)',
    ])('cannot be "%s"', (url) => {
      const { payload, errors } = validateForm(form(url))

      expect(payload).toBeNull()
      expect(Object.keys(errors)).toEqual([key])
    })

    it.each([
      'https://example.com/x?a=b#c',
      'http://192.168.1.50:5678/webhook/canary',
    ])('can be %s', (url) => {
      expect(validateForm(form(url)).payload).not.toBeNull()
    })
  })
})

describe('the bait of an .env file', () => {
  it('cannot be left out altogether', async () => {
    answerPosts(500, '')
    await openFormFor('envfile')
    for (const chosen of INITIAL_FORM.envfileIncludeKeys) {
      find(`[value="${chosen}"]`).click()
    }

    submit()

    await eventually(() => expect(page()).toContain('choose at least one'))
  })
})

describe('the request for a token', () => {
  const everything: FormState = {
    ...FILLED,
    filename: 'salaries.docx',
    webhookUrl: 'https://hooks.example.com/x',
    slowredirectDestination: 'https://example.com',
    envfileIncludeKeys: ['db'],
  }

  it.each([
    ['webbug', false, undefined],
    ['mysql', false, undefined],
    ['slowredirect', false, { destination_url: 'https://example.com' }],
    ['docx', true, undefined],
    ['pdf', true, undefined],
    ['kubeconfig', true, undefined],
    ['envfile', true, { include_keys: ['db'] }],
  ] as const)('for a %s has what belongs to it', (type, isFile, metadata) => {
    const payload = buildPayload({ ...everything, type })

    expect(payload.filename).toBe(isFile ? 'salaries.docx' : undefined)
    expect(payload.metadata).toEqual(metadata)
    expect(payload.webhook_url).toBeUndefined()
  })
})

describe('a request that the backend refuses', () => {
  it('shows the reason at the field', async () => {
    answerPosts(400, {
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'wrong field',
        fields: { 'metadata.destination_url': 'not that one' },
      },
    })
    await openFormFor('slowredirect')
    await eventually(() => find('[name="metadata_destination_url"]'))
    fill('metadata_destination_url', 'https://example.com')

    submit()

    await eventually(() =>
      expect(errorBelow('metadata_destination_url')).toBe('not that one')
    )
  })

  it.each([
    [429, 'RATE_LIMITED', 'Retry after 1800 seconds.'],
    [503, 'SERVICE_UNAVAILABLE', 'the database does not answer'],
  ])('with a %i shows its words at the button', async (status, code, said) => {
    answerPosts(status, { success: false, error: { code, message: said } })
    await openFormFor('webbug')

    submit()

    await eventually(() => expect(find('form > [role="alert"]')).toBeTruthy())
    expect(find('form > [role="alert"]').textContent).toBe(said)
  })

  it('without a word of its own is explained at the button', async () => {
    answerPosts(502, '<html>Bad Gateway</html>')
    await openFormFor('webbug')

    submit()

    await eventually(() =>
      expect(find('form > [role="alert"]').textContent).toContain(
        'temporarily unavailable'
      )
    )
    expect(page()).not.toContain('Request failed')
  })

  it('leaves the detail to the console', async () => {
    answerPosts(429, {
      success: false,
      error: { code: 'RATE_LIMITED', message: 'Retry after 1800 seconds.' },
    })
    await openFormFor('webbug')

    submit()

    await eventually(() =>
      expect(console.error).toHaveBeenCalledWith(
        expect.objectContaining({
          message: 'Request failed with status code 429',
        })
      )
    )
  })

  it.each([
    [400, 'TURNSTILE_FAILED', 2],
    [429, 'RATE_LIMITED', 1],
  ])('with a %i %s has shown the human check %i times', async (...row) => {
    const [status, code, times] = row
    const render = vi.fn(() => 'the-widget')
    window.turnstile = { render, remove: () => undefined }
    vi.stubEnv('VITE_TURNSTILE_SITE_KEY', 'the-site-key')
    answerPosts(status, { success: false, error: { code, message: 'no' } })
    await openFormFor('webbug')
    await eventually(() => expect(render).toHaveBeenCalledTimes(1))

    submit()

    await eventually(() =>
      expect(find('form > [role="alert"]').textContent).toBe('no')
    )
    await eventually(() => expect(render).toHaveBeenCalledTimes(times))
  })
})
