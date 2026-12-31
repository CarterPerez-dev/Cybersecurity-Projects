// ===================
// © AngelaMos | 2026
// routers.test.tsx
//
// Tests that the frame says something while the first page is on its way
//
// The file of the page never arrives here. App.test.tsx has what happens when a
// page breaks.
//
// Connects to:
//   routers.tsx - the routes under test
//   shell.tsx - PageLoading is what the frame shows meanwhile
// ===================

import { createRoot, type Root } from 'react-dom/client'
import { RouterProvider } from 'react-router-dom'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { router } from './routers'

vi.mock('@/pages/browser', () => new Promise(() => undefined))

let root: Root

beforeEach(() => {
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
})

it('says that the first page is loading', async () => {
  root.render(<RouterProvider router={router} />)

  await vi.waitFor(() =>
    expect(document.querySelector('main')?.textContent).toContain('Loading')
  )
})
