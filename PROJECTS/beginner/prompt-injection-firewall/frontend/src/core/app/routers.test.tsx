// ===================
// © AngelaMos | 2026
// routers.test.tsx
//
// Tests that the frame stays while the page loads and when it breaks
//
// Each test puts something in place of the arena: a page that throws, and one
// that never arrives.
//
// Connects to:
//   routers.tsx - the routes under test
//   shell.tsx - has the frame and what it shows meanwhile
// ===================

import { createRoot, type Root } from 'react-dom/client'
import { RouterProvider } from 'react-router-dom'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { COPY } from '@/config'
import { router } from './routers'

const BROKEN = 'this page broke'

vi.mock('@/pages/arena', () => ({
  Component: () => {
    throw new Error(BROKEN)
  },
}))

let root: Root

const page = (): string => document.body.textContent ?? ''

const shows = (text: string): Promise<void> =>
  vi.waitFor(() => expect(page()).toContain(text))

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

it('a page that breaks says so inside of the frame, and loads again', async () => {
  root.render(<RouterProvider router={router} />)
  await shows(BROKEN)
  expect(page()).toContain(COPY.ERRORS.DEFAULT)
  expect(page()).toContain(COPY.FOOTER_SPEC)

  const reload = vi.fn()
  vi.stubGlobal('location', { ...window.location, reload })
  document.querySelector<HTMLButtonElement>('main button')?.click()
  expect(reload).toHaveBeenCalledOnce()
})

it('says that the first page is loading', async () => {
  vi.resetModules()
  vi.doMock('@/pages/arena', () => new Promise(() => undefined))
  const { router: starting } = await import('./routers')
  root.render(<RouterProvider router={starting} />)

  await shows(COPY.SUBMITTING)
})
