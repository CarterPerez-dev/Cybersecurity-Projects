// ===================
// © AngelaMos | 2026
// App.test.tsx
//
// Tests that one broken page does not cost the others
//
// open() starts a fresh copy of the application at one path,
// with the real router, shell, and query client, on an API
// that answers everything. breakPage replaces a page by one
// that crashes, by one whose file is not on the server any
// more, as after a new deployment, or by one that takes for
// ever to arrive. The menu has to work in each case. If the
// menu itself breaks, there is still a message and a way to
// try again. Connects to App.tsx, core/app/routers,
// core/app/shell, core/lib, testing/api
// ===================
// @vitest-environment jsdom

import {
  cleanup,
  configure,
  fireEvent,
  render,
  screen,
} from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { API_ENDPOINTS, ROUTES } from '@/config'

configure({ asyncUtilTimeout: 10_000 })
vi.setConfig({ testTimeout: 30_000 })

const PAGES = ['Dashboard', 'Threats', 'Models']

const ANSWERS: Record<string, unknown> = {
  [API_ENDPOINTS.STATS]: {
    time_range: '24h',
    threats_stored: 0,
    threats_detected: 0,
    severity_breakdown: { high: 0, medium: 0, low: 0 },
    top_source_ips: [],
    top_attacked_paths: [],
  },
  [API_ENDPOINTS.THREATS.LIST]: { total: 0, limit: 50, offset: 0, items: [] },
  [API_ENDPOINTS.MODELS.STATUS]: {
    models_loaded: false,
    detection_mode: 'rules',
    active_models: [],
    last_retrain: null,
  },
}

const breakPage = (name: string, page: () => unknown): void => {
  vi.doMock(`@/pages/${name}`, page as () => Promise<object>)
}

const open = async (path: string): Promise<void> => {
  window.history.replaceState(null, '', path)
  const { serve } = await import('@/testing/api')
  serve((url) => ({ status: 200, data: ANSWERS[url] }))
  const { default: App } = await import('./App')
  render(<App />)
}

const menuLink = (label: string): HTMLElement =>
  screen.getByRole('link', { name: label })

const expectMenu = (): void => {
  for (const label of PAGES) expect(menuLink(label)).toBeDefined()
}

beforeEach(() => {
  vi.resetModules()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.stubGlobal(
    'WebSocket',
    class {
      close(): void {}
    }
  )
})

afterEach(() => {
  cleanup()
  for (const name of PAGES) vi.doUnmock(`@/pages/${name.toLowerCase()}`)
  vi.doUnmock('@/core/lib')
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('a page that crashes', () => {
  beforeEach(() => {
    breakPage('threats', () => ({
      Component: () => {
        throw new Error('no such column')
      },
    }))
  })

  it('says why, and leaves the menu where it is', async () => {
    await open(ROUTES.THREATS)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('no such column')
    expectMenu()
  })

  it('is forgotten on the next page', async () => {
    await open(ROUTES.THREATS)
    await screen.findByRole('alert')

    fireEvent.click(menuLink('Models'))

    expect(await screen.findByText('Retrain Models')).toBeDefined()
    expect(screen.queryByRole('alert')).toBeNull()
  })
})

describe('a page whose file is gone', () => {
  beforeEach(() => {
    breakPage('threats', () => {
      throw new TypeError('Failed to fetch dynamically imported module')
    })
  })

  it('can be tried again, and costs no other page', async () => {
    await open(ROUTES.MODELS)
    await screen.findByText('Retrain Models')

    fireEvent.click(menuLink('Threats'))
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Could not load this page')
    expectMenu()

    const { location } = window
    const reload = vi.fn()
    vi.stubGlobal('location', { reload })
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    vi.stubGlobal('location', location)
    expect(reload).toHaveBeenCalledOnce()

    fireEvent.click(menuLink('Models'))
    expect(await screen.findByText('Retrain Models')).toBeDefined()
    expect(screen.queryByRole('alert')).toBeNull()
  })
})

describe('a shell that crashes', () => {
  it('leaves a message and a way to try again', async () => {
    vi.doMock('@/core/lib', () => ({
      useUIStore: () => {
        throw new Error('no such setting')
      },
    }))
    await open(ROUTES.DASHBOARD)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Could not load this page')
    expect(alert.textContent).toContain('no such setting')
    expect(screen.getByRole('button', { name: 'Retry' })).toBeDefined()
  })
})

describe('the first page', () => {
  it.each([ROUTES.DASHBOARD, '/nowhere'])(
    'is announced at %s until it has arrived',
    async (path) => {
      breakPage('dashboard', () => new Promise(() => {}))
      await open(path)

      expect(await screen.findByText('Loading...')).toBeDefined()
      expectMenu()
    }
  )

  it('is the dashboard for a path that does not exist', async () => {
    const { length } = window.history
    await open('/nowhere')

    expect(await screen.findByText('Threats Detected')).toBeDefined()
    expect(window.location.pathname).toBe(ROUTES.DASHBOARD)
    expect(window.history).toHaveLength(length)
  })
})
