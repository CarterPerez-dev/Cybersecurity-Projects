// ===================
// ©AngelaMos | 2026
// Globe.test.tsx
//
// Tests for the dot on the globe, and for a browser that cannot draw the globe
//
// The globe itself is a stand-in, because it needs WebGL.
//
// Tests:
//   The dot reads LIVE after a heartbeat and NO SIGNAL when they stop
//   The heartbeat looks live in the footer exactly as long as on the globe
//   A globe that cannot be drawn leaves the reason, and the rest still works
//
// Connects to:
//   Globe.tsx, StatusFooter.tsx - under test
//   heartbeat.ts - has the time of the last heartbeat
//   harness.tsx - renders both and moves the clock
// ===================

import { act } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import { StatusFooter } from '@/pages/dashboard/StatusFooter'
import { useHeartbeat } from '@/stores/heartbeat'
import { advance, fakeBackend, render } from '@/test/harness'
import { Globe } from './Globe'

const drawGlobe = vi.hoisted(() => vi.fn())
vi.mock('react-globe.gl', () => ({ default: drawGlobe }))

const SECOND = 1_000
const SIZE = { width: 800, height: 600 }

const onGlobe = (page: HTMLElement): string | null | undefined =>
  page.querySelector('[class*=hbLabel]')?.textContent

const inFooter = (page: HTMLElement): string | undefined =>
  [...page.querySelectorAll('[class*=entry]')]
    .find((entry) => entry.textContent.startsWith('WS'))
    ?.querySelector('[class*=dot]')
    ?.className.match(/live|stale/)?.[0]

const renderGlobe = (): Promise<HTMLElement> =>
  render(
    <>
      <Globe />
      <StatusFooter />
    </>
  )

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('fetch', async () => ({ json: async () => ({ features: [] }) }))
  vi.stubGlobal(
    'ResizeObserver',
    class {
      readonly observe: () => void
      constructor(report: (entries: object[]) => void) {
        this.observe = () => report([{ contentRect: SIZE }])
      }
      disconnect(): void {}
    }
  )
  drawGlobe.mockReset().mockReturnValue(null)
  fakeBackend(() => ({ data: [] }))
  useHeartbeat.setState({ lastTs: null })
})

it('loses the signal at the same moment as the footer', async () => {
  const page = await renderGlobe()
  expect(drawGlobe).toHaveBeenCalled()
  expect([onGlobe(page), inFooter(page)]).toEqual(['CONNECTING', 'stale'])

  await act(async () => useHeartbeat.getState().beat())
  for (let seconds = 0; seconds <= 20; seconds++) {
    const isLive = onGlobe(page) === 'LIVE'
    expect(inFooter(page), `after ${seconds} s`).toBe(isLive ? 'live' : 'stale')
    expect(isLive, `after ${seconds} s`).toBe(seconds <= 12)
    await advance(SECOND)
  }
  expect(onGlobe(page)).toBe('NO SIGNAL')
})

it('says why the globe cannot be drawn, and leaves the rest as it is', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  drawGlobe.mockImplementation(() => {
    throw new Error('no WebGL context')
  })
  const page = await renderGlobe()
  expect(page.textContent).toContain('The globe cannot be shown')
  expect(page.textContent).toContain('no WebGL context')
  expect(page.textContent).not.toContain('drag to rotate')

  await act(async () => useHeartbeat.getState().beat())
  expect([onGlobe(page), inFooter(page)]).toEqual(['LIVE', 'live'])
})
