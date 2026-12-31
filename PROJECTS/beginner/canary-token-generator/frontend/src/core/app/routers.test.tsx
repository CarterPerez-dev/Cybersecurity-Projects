// ===================
// ©AngelaMos | 2026
// routers.test.tsx
//
// Tests for the routes when the code of a page does not arrive
//
// The manage page is replaced by a file that cannot be loaded, and the page for
// unknown paths by one that throws.
//
// Tests:
//   Whoever opens such a page sees one that belongs to the site, and no stack
//   Its button loads everything again
//   The console has the error
//
// Connects to:
//   routers.tsx, shell.tsx - the code under test
// ===================

import { createRoot, type Root } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { manageRoute } from '@/config'
import { routes } from './routers'

vi.mock('@/pages/manage', () => {
  throw new Error('404 for manage-4f1a.js')
})

vi.mock('@/pages/notfound', () => ({
  Component: () => {
    throw new Error('geo is undefined')
  },
}))

let root: Root

const page = (): string => document.body.textContent ?? ''

const messagesOf = (error: unknown): string =>
  error instanceof Error ? error.message + messagesOf(error.cause) : ''

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
  vi.restoreAllMocks()
})

describe.each([
  ['whose code does not arrive', manageRoute('some-id'), 'manage-4f1a.js'],
  ['that throws', '/nowhere', 'geo is undefined'],
])('a page %s', (_, path, detail) => {
  it('leaves the visitor on the site, with a way to go on', async () => {
    const reload = vi
      .spyOn(window.location, 'reload')
      .mockImplementation(() => undefined)

    root.render(
      <RouterProvider
        router={createMemoryRouter(routes, { initialEntries: [path] })}
      />
    )
    await vi.waitFor(() => expect(page()).toContain('THIS PAGE GOT LOST'))

    expect(page()).toContain('FIELD STATION')
    expect(page()).not.toContain('Unexpected Application Error')
    expect(page()).not.toContain(detail)
    await vi.waitFor(() =>
      expect(
        vi.mocked(console.error).mock.calls.flat().map(messagesOf).join()
      ).toContain(detail)
    )

    document.querySelector('button')?.click()
    expect(reload).toHaveBeenCalledOnce()
  })
})
