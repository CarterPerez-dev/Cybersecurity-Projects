// ===================
// © AngelaMos | 2026
// App.test.tsx
//
// Tests for the page that an address leads to
//
// The real routes and pages are rendered into a page in memory, with the real
// router on a history that a test sets and reads. The pages are loaded beforehand,
// so no test has to wait for that.
//
// Tests:
//   An address without a page gets the 404 page, also if it cannot be decoded
//   Its button leads to the home page
//
// Connects to:
//   App.tsx - under test
//   NotFound.tsx, Home.tsx - the pages that it loads here
// ===================
// @vitest-environment happy-dom

import { createMemoryHistory, MemoryRouter } from '@solidjs/router'
import { render } from 'solid-js/web'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import App from './App'

let leave: () => void = () => undefined

function visit(address: string) {
  const history = createMemoryHistory()
  history.set({ value: address })
  leave = render(
    () => (
      <MemoryRouter history={history}>
        <App />
      </MemoryRouter>
    ),
    document.body.appendChild(document.createElement('div'))
  )
  return history
}

async function sees(text: string): Promise<void> {
  await vi.waitFor(() => expect(document.body.textContent).toContain(text))
}

beforeAll(async () => {
  await Promise.all([import('./pages/Home'), import('./pages/NotFound')])
})

afterEach(() => {
  leave()
  document.body.replaceChildren()
})

describe('an address without a page', () => {
  it.each(['/nothing/here', '/%', '/chat%', '/%E0%A4', '/nothing#%'])(
    'gets the 404 page (%s)',
    async (address) => {
      visit(address)

      await sees('PAGE NOT FOUND')
    }
  )

  it('has a way to the home page', async () => {
    const history = visit('/%E0%A4')
    await sees('GO HOME')

    document.querySelector('button')?.click()

    await sees('GET STARTED')
    expect(history.get()).toBe('/')
  })
})
