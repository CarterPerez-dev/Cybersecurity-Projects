// ===================
// ©AngelaMos | 2026
// routers.test.tsx
//
// Tests that a page which breaks or is still loading leaves the rest alone
//
// The pages are stand-ins: the scope throws, the intel page only says its name,
// and the file of the landing page cannot be loaded.
//
// Connects to:
//   routers.tsx - the routes under test
//   shell.tsx - has the frame and what it shows meanwhile
// ===================

import { createRoot, type Root } from 'react-dom/client'
import { RouterProvider } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ROUTES } from '@/config'
import { router } from './routers'

const { BROKEN, GONE, INTEL } = vi.hoisted(() => ({
  BROKEN: 'this page broke',
  GONE: 'this file is gone',
  INTEL: 'the intel page',
}))
const FRAME = 'passive tls surveillance'

vi.mock('@/pages/scope', () => ({
  Component: () => {
    throw new Error(BROKEN)
  },
}))
vi.mock('@/pages/intel', () => ({ Component: () => INTEL }))
vi.mock('@/pages/landing', () => ({
  get Component() {
    throw new Error(GONE)
  },
}))

let root: Root

const page = (): string => document.body.textContent ?? ''

const shows = (text: string): Promise<void> =>
  vi.waitFor(() => expect(page()).toContain(text))

beforeEach(async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  await router.navigate(ROUTES.INTEL)
  root = createRoot(document.body.appendChild(document.createElement('div')))
  root.render(<RouterProvider router={router} />)
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('a page that breaks', () => {
  it('says so inside of the frame', async () => {
    await router.navigate(ROUTES.SCOPE)
    await shows(BROKEN)
    expect(page()).toContain('signal lost')
    expect(page()).toContain(FRAME)
  })

  it('leaves the other pages alone', async () => {
    await router.navigate(ROUTES.SCOPE)
    await shows(BROKEN)
    await router.navigate(ROUTES.INTEL)
    await shows(INTEL)
    expect(page()).not.toContain('signal lost')
  })

  it('says so as well when its file cannot be loaded, and loads again', async () => {
    await router.navigate(ROUTES.HOME)
    await shows(GONE)
    expect(page()).toContain('signal lost')

    const reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
    document.querySelector('button')?.click()
    expect(reload).toHaveBeenCalledOnce()
  })
})

it.each([ROUTES.HOME, ROUTES.SCOPE, ROUTES.INTEL, '/no-such-page'])(
  'says that %s is loading when it is the first page',
  async (path) => {
    for (const name of ['landing', 'scope', 'intel']) {
      vi.doMock(`@/pages/${name}`, () => new Promise(() => undefined))
    }
    vi.resetModules()
    window.history.replaceState(null, '', path)
    const { router: starting } = await import('./routers')
    root.render(<RouterProvider router={starting} />)

    await vi.waitFor(() =>
      expect(document.querySelector('[class*=loading]')).not.toBeNull()
    )
  }
)
