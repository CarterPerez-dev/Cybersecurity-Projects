// ===================
// ©AngelaMos | 2026
// About.test.tsx
//
// Tests for the credits and notices in the About dialog
//
// Tests:
//   The links in the credits follow the source of the outages, IODA or Radar
//   The notice of the NVD is there, word for word
//
// Connects to:
//   About.tsx - under test
//   harness.tsx - fakeBackend() says which collectors are running
// ===================

import { beforeEach, expect, it, vi } from 'vitest'
import { fakeBackend, render } from '@/test/harness'
import { About } from './About'

const running = (...names: string[]): object[] =>
  names.map((name) => ({
    name,
    state: 'healthy',
    stale: false,
    last_success_at: null,
    interval_seconds: 300,
  }))

beforeEach(() => {
  vi.useFakeTimers()
})

it.each([
  ['ioda', ['IODA', 'https://ioda.inetintel.cc.gatech.edu/']],
  [
    'cfradar',
    ['CC BY-NC 4.0', 'https://creativecommons.org/licenses/by-nc/4.0/'],
  ],
])('credits the sources in use, here %s', async (outageSource, credit) => {
  fakeBackend(() => ({ data: running('dshield', outageSource) }))
  const dialog = await render(<About />)
  const links = [...dialog.querySelectorAll('a')].map((link) => [
    link.textContent,
    link.href,
  ])
  expect(links).toEqual([
    ['CC BY-NC-SA 4.0', 'https://creativecommons.org/licenses/by-nc-sa/4.0/'],
    ['CC BY-SA 4.0', 'https://creativecommons.org/licenses/by-sa/4.0/'],
    credit,
    ['GDELT Project', 'https://www.gdeltproject.org/'],
  ])
})

it('shows the notice that the NVD asks for', async () => {
  fakeBackend(() => ({ data: running() }))
  const dialog = await render(<About />)
  expect([...dialog.querySelectorAll('p')].map((p) => p.textContent)).toContain(
    'This product uses the NVD API but is not endorsed or certified by the NVD.'
  )
})
