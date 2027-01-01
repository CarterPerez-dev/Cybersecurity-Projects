// ===================
// © AngelaMos | 2026
// useAlerts.test.tsx
//
// Tests that a page holds one alert socket while it is open,
// and none after it was left, and that it keeps the newest
// alerts which the socket delivers. The socket goes to the
// address behind which both proxies have the alerts
//
// Runs the real hook on a stand-in for the browser WebSocket
// that counts live sockets. Like the real one, it reports
// opening and closing later than the call that caused it, and
// closing before it has opened is an error. Every socket the
// hook forgets would deliver each alert once more. StrictMode
// mounts twice, as main.tsx does in development. Browsers
// leave most of crypto out of pages that came over HTTP from
// another machine. Connects to api/hooks/useAlerts
// ===================
// @vitest-environment jsdom

import { act, renderHook } from '@testing-library/react'
import { StrictMode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ALERTS } from '@/config'
import { useAlerts } from './useAlerts'

const OPENING_MS = 5
const CLOSING_MS = 20
const LONG_AFTER_MS = ALERTS.RECONNECT_MAX_MS * 2

const ALERT = {
  event: 'threat',
  timestamp: '2026-12-22T15:00:00Z',
  source_ip: '203.0.113.7',
  request_method: 'GET',
  request_path: '/search',
  query_string: 'q=1',
  threat_score: 0.9,
  severity: 'HIGH',
  component_scores: {},
}

class FakeSocket {
  static live: FakeSocket[] = []
  static created = 0

  readonly url: string
  onopen: (() => void) | null = null
  onclose: (() => void) | null = null
  onerror: (() => void) | null = null
  onmessage: ((event: { data: string }) => void) | null = null
  private hasOpened = false

  constructor(url: string) {
    this.url = url
    FakeSocket.created += 1
    FakeSocket.live.push(this)
    setTimeout(() => {
      if (!FakeSocket.live.includes(this)) return
      this.hasOpened = true
      this.onopen?.()
    }, OPENING_MS)
  }

  close(): void {
    this.end(!this.hasOpened)
  }

  fail(): void {
    this.end(true)
  }

  private end(isError: boolean): void {
    if (!FakeSocket.live.includes(this)) return
    FakeSocket.live = FakeSocket.live.filter((socket) => socket !== this)
    setTimeout(() => {
      if (isError) this.onerror?.()
      this.onclose?.()
    }, CLOSING_MS)
  }
}

const wait = (milliseconds: number): Promise<void> =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(milliseconds)
  })

const publishAlert = (message: object = ALERT): void =>
  act(() => {
    const data = JSON.stringify(message)
    for (const socket of FakeSocket.live) socket.onmessage?.({ data })
  })

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('WebSocket', FakeSocket)
  FakeSocket.live = []
  FakeSocket.created = 0
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('useAlerts', () => {
  it.each([
    ['http://localhost:46969', 'ws://localhost:46969/ws/alerts'],
    ['https://vigil.example.com', 'wss://vigil.example.com/ws/alerts'],
  ])('listens where a page of %s comes from', (page, socket) => {
    vi.stubGlobal('location', new URL(page))
    const { unmount } = renderHook(useAlerts)

    expect(FakeSocket.live.map(({ url }) => url)).toEqual([socket])
    unmount()
  })

  it('shows an alert once when React mounts the page twice', async () => {
    const page = renderHook(useAlerts, { wrapper: StrictMode })
    await wait(CLOSING_MS)
    expect(page.result.current.isConnected).toBe(true)
    expect(page.result.current.connectionError).toBeNull()

    await wait(LONG_AFTER_MS)
    publishAlert()

    expect(FakeSocket.live).toHaveLength(1)
    expect(page.result.current.alerts).toHaveLength(1)
    page.unmount()
  })

  it('closes its socket for good when the page is left', async () => {
    for (let visit = 0; visit < 3; visit += 1) {
      const page = renderHook(useAlerts)
      await wait(OPENING_MS)
      page.unmount()
      await wait(LONG_AFTER_MS)
      expect(FakeSocket.live).toHaveLength(0)
    }

    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    publishAlert()

    expect(page.result.current.alerts).toHaveLength(1)
    page.unmount()
  })

  it('tells alerts apart on a page opened over plain HTTP', async () => {
    vi.stubGlobal('crypto', {})
    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    publishAlert()
    publishAlert()

    const ids = page.result.current.alerts.map((alert) => alert.id)
    expect(ids).toHaveLength(2)
    expect(ids).not.toContain(undefined)
    expect(new Set(ids).size).toBe(2)
    page.unmount()
  })

  it('keeps the newest alerts, and only so many', async () => {
    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    for (let i = 1; i <= ALERTS.MAX_ITEMS + 3; i += 1) {
      publishAlert({ ...ALERT, request_path: `/attack/${i}` })
    }

    const paths = page.result.current.alerts.map((alert) => alert.request_path)
    expect(paths).toHaveLength(ALERTS.MAX_ITEMS)
    expect(paths[0]).toBe(`/attack/${ALERTS.MAX_ITEMS + 3}`)
    expect(paths.at(-1)).toBe('/attack/4')
    page.unmount()
  })

  it.each([
    ['of another kind', { ...ALERT, event: 'heartbeat' }],
    ['without a score', { ...ALERT, threat_score: undefined }],
    ['with a text for a score', { ...ALERT, threat_score: '0.9' }],
  ])('ignores a message %s', async (_name, message) => {
    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    publishAlert(message)
    expect(page.result.current.alerts).toEqual([])

    publishAlert()
    expect(page.result.current.alerts).toHaveLength(1)
    page.unmount()
  })

  it('does not reconnect when the page is left during a retry', async () => {
    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    FakeSocket.live[0].fail()
    await wait(CLOSING_MS)

    page.unmount()
    await wait(LONG_AFTER_MS)

    expect(FakeSocket.created).toBe(1)
  })

  it('reconnects with delays that grow up to a limit until it succeeds', async () => {
    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    expect(page.result.current.isConnected).toBe(true)

    const expectRetryAfter = async (delay: number): Promise<void> => {
      FakeSocket.live[0].fail()
      await wait(CLOSING_MS)
      expect(page.result.current.isConnected).toBe(false)
      const { created } = FakeSocket

      await wait(delay - 1)
      expect(FakeSocket.created).toBe(created)
      await wait(1)
      expect(FakeSocket.created).toBe(created + 1)
    }
    for (const doublings of [0, 1, 2, 3, 4]) {
      await expectRetryAfter(ALERTS.RECONNECT_BASE_MS * 2 ** doublings)
    }
    await expectRetryAfter(ALERTS.RECONNECT_MAX_MS)
    await expectRetryAfter(ALERTS.RECONNECT_MAX_MS)

    await wait(OPENING_MS)
    expect(page.result.current.isConnected).toBe(true)
    await expectRetryAfter(ALERTS.RECONNECT_BASE_MS)
    page.unmount()
  })

  it('reports a failed connection until there is a new one', async () => {
    const page = renderHook(useAlerts)
    await wait(OPENING_MS)
    FakeSocket.live[0].fail()
    await wait(CLOSING_MS)

    expect(page.result.current.connectionError).toBe(
      'WebSocket connection failed'
    )

    await wait(ALERTS.RECONNECT_BASE_MS + OPENING_MS)
    expect(page.result.current.connectionError).toBeNull()
    page.unmount()
  })
})
