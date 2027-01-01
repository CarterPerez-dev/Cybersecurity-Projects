// ===================
// ©AngelaMos | 2026
// turnstile.test.tsx
//
// Tests for the human check, with a stand-in for the script of Cloudflare
//
// The elements for the script are caught before they are in the page, so nothing
// is loaded. arrive() and fail() do what the browser would do with the last one.
// Each test gets fresh modules, because index.tsx remembers the script.
//
// Tests:
//   If the script does not come, the page says so and can ask for it again
//   Two widgets wait for the same script
//   A request has the token of the widget, until that expires, fails or is gone
//
// Connects to:
//   index.tsx - the code under test
//   client.ts - sends the token
// ===================

import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

type WidgetOptions = Parameters<NonNullable<Window['turnstile']>['render']>[1]

const HEADER = 'CF-Turnstile-Response'

let root: Root
let scripts: HTMLScriptElement[]
let widgets: WidgetOptions[]
let api: typeof import('@/api')
let turnstile: typeof import('./index')

const page = (): string => document.body.textContent ?? ''

function arrive(): void {
  window.turnstile = {
    render: (_, options) => {
      widgets.push(options)
      return `widget-${widgets.length}`
    },
    remove: () => undefined,
  }
  window.onloadTurnstileCallback?.()
}

const fail = (): boolean | undefined =>
  scripts.at(-1)?.dispatchEvent(new Event('error'))

async function sentToken(): Promise<unknown> {
  let sent: unknown
  api.apiClient.defaults.adapter = async (config) => {
    sent = config.headers.get(HEADER)
    return { data: '', status: 200, statusText: '', headers: {}, config }
  }
  await api.apiClient.get('/')
  return sent
}

async function show(count = 1): Promise<void> {
  root.render(
    Array.from({ length: count }, (_, index) => (
      <turnstile.Turnstile
        key={String(index)}
        siteKey="the-site-key"
        renderFailure={(retry) => (
          <button type="button" onClick={retry}>
            it did not come
          </button>
        )}
      />
    ))
  )
  await vi.waitFor(() => expect(scripts).toHaveLength(1))
}

beforeEach(async () => {
  vi.resetModules()
  api = await import('@/api')
  turnstile = await import('./index')
  scripts = []
  widgets = []
  vi.spyOn(document.head, 'appendChild').mockImplementation((node) => {
    scripts.push(node as unknown as HTMLScriptElement)
    return node
  })
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
  delete window.turnstile
  vi.restoreAllMocks()
})

describe('a script that does not come', () => {
  it('can be asked for again until it does', async () => {
    await show()
    for (const next of [2, 3]) {
      fail()
      await vi.waitFor(() => expect(page()).toContain('it did not come'))
      document.querySelector('button')?.click()
      await vi.waitFor(() => expect(scripts).toHaveLength(next))
      expect(page()).not.toContain('it did not come')
    }

    arrive()

    await vi.waitFor(() => expect(widgets).toHaveLength(1))
    expect(widgets[0]?.sitekey).toBe('the-site-key')
  })
})

describe('the script', () => {
  it('is loaded from Cloudflare, and only once', async () => {
    await show(2)
    expect(scripts[0]?.src).toMatch(/^https:\/\/challenges\.cloudflare\.com\//)

    arrive()

    await vi.waitFor(() => expect(widgets).toHaveLength(2))
    expect(scripts).toHaveLength(1)
  })
})

describe('the token of the widget', () => {
  it('goes along with a request while it is good', async () => {
    await show()
    arrive()
    await vi.waitFor(() => expect(widgets).toHaveLength(1))
    expect(await sentToken()).toBeUndefined()

    for (const end of ['expired-callback', 'error-callback'] as const) {
      widgets[0]?.callback?.('a-token')
      expect(await sentToken()).toBe('a-token')
      widgets[0]?.[end]?.()
      expect(await sentToken()).toBeUndefined()
    }

    widgets[0]?.callback?.('another-token')
    expect(await sentToken()).toBe('another-token')
    root.render(null)
    await vi.waitFor(async () => expect(await sentToken()).toBeUndefined())
  })
})
