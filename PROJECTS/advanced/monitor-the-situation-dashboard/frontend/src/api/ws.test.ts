// ===================
// ©AngelaMos | 2026
// ws.test.ts
//
// Tests for the WebSocket client of the dashboard
//
// A fake driver takes the place of the browser's WebSocket, so each test decides
// when the connection opens, delivers a message or closes. The messages have the
// form that the backend gives them.
//
// Tests:
//   The init message waits for setReady() and is sent again after a reconnect
//   Events are held back until setReady() is called, and again after hold()
//   The first connection after a failure or a loss is reported
//   The delay of a reconnect is random, between half and all of the backoff
//   Nothing reconnects after disconnect(), and broken JSON is ignored
//   The driver for the browser asks the backend for the topics that it gets
//
// Connects to:
//   ws.ts - createDashboardWS() and browserDriver() are under test
//   harness.tsx - FakeSocket is the WebSocket behind browserDriver()
//   envelope.go - gives a message its form in the backend
// ===================

import { afterEach, describe, expect, it, vi } from 'vitest'
import { FakeSocket, useFakeSockets } from '@/test/harness'
import {
  browserDriver,
  createDashboardWS,
  type WSDriver,
  type WSEvent,
} from './ws'

const HEARTBEAT: WSEvent = {
  ch: 'heartbeat',
  data: { uptime: 5 },
  ts: '2026-12-22T12:00:00.123456789Z',
}

class FakeDriver implements WSDriver {
  onOpen: (() => void) | null = null
  onMessage: ((data: string) => void) | null = null
  onClose: (() => void) | null = null
  sent: string[] = []
  closed = false

  send(s: string) {
    this.sent.push(s)
  }

  close() {
    if (this.closed) return
    this.closed = true
    this.onClose?.()
  }

  fire(event: WSEvent) {
    this.onMessage?.(JSON.stringify(event))
  }

  open() {
    this.onOpen?.()
  }
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
})

describe('dashboard WS', () => {
  it('does not send init until setReady() is called', () => {
    const drv = new FakeDriver()
    const ws = createDashboardWS({ driver: () => drv })
    ws.connect()
    drv.open()
    expect(drv.sent).toEqual([])
    ws.setReady()
    expect(drv.sent).toContain('{"op":"init"}')
    ws.disconnect()
  })

  it('buffers events received before ready, replays on setReady', () => {
    const drv = new FakeDriver()
    const events: WSEvent[] = []
    const ws = createDashboardWS({
      driver: () => drv,
      onEvent: (e) => events.push(e),
    })
    ws.connect()
    drv.open()
    drv.fire(HEARTBEAT)
    expect(events).toEqual([])
    ws.setReady()
    expect(events).toEqual([HEARTBEAT])
    ws.disconnect()
  })

  it('forwards events received after ready immediately', () => {
    const drv = new FakeDriver()
    const events: WSEvent[] = []
    const ws = createDashboardWS({
      driver: () => drv,
      onEvent: (e) => events.push(e),
    })
    ws.connect()
    drv.open()
    ws.setReady()
    drv.fire(HEARTBEAT)
    expect(events).toEqual([HEARTBEAT])
    ws.disconnect()
  })

  it('buffers again while it is held', () => {
    const drv = new FakeDriver()
    const events: WSEvent[] = []
    const ws = createDashboardWS({
      driver: () => drv,
      onEvent: (e) => events.push(e),
    })
    ws.connect()
    drv.open()
    ws.setReady()
    ws.hold()
    drv.fire(HEARTBEAT)
    expect(events).toEqual([])
    ws.setReady()
    expect(events).toEqual([HEARTBEAT])
    ws.disconnect()
  })

  it('reconnects with backoff after drop and resends init when ready', async () => {
    const drivers: FakeDriver[] = []
    const ws = createDashboardWS({
      driver: () => {
        const d = new FakeDriver()
        drivers.push(d)
        return d
      },
      backoff: { initialMs: 5, maxMs: 20 },
    })
    ws.connect()
    drivers[0].open()
    ws.setReady()
    expect(drivers[0].sent).toContain('{"op":"init"}')

    drivers[0].close()
    await new Promise((r) => setTimeout(r, 50))

    expect(drivers.length).toBeGreaterThanOrEqual(2)
    drivers[1].open()
    expect(drivers[1].sent).toContain('{"op":"init"}')
    ws.disconnect()
  })

  it.each([
    ['after it was lost', true],
    ['after the first attempt failed', false],
  ])('reports a connection %s', async (_, wasOpen) => {
    const drivers: FakeDriver[] = []
    const onReconnect = vi.fn()
    const ws = createDashboardWS({
      driver: () => {
        const d = new FakeDriver()
        drivers.push(d)
        return d
      },
      onReconnect,
      backoff: { initialMs: 5, maxMs: 20 },
    })
    ws.connect()
    if (wasOpen) drivers[0].open()
    drivers[0].close()
    await vi.waitFor(() => expect(drivers).toHaveLength(2))
    expect(onReconnect).not.toHaveBeenCalled()

    drivers[1].open()
    expect(onReconnect).toHaveBeenCalledOnce()
    ws.disconnect()
  })

  it.each([
    ['earliest', 0, 500],
    ['latest', 0.999, 999],
  ])('spreads reconnects: %s', (_, random, delayMs) => {
    vi.useFakeTimers()
    vi.spyOn(Math, 'random').mockReturnValue(random)
    const drivers: FakeDriver[] = []
    const ws = createDashboardWS({
      driver: () => {
        const d = new FakeDriver()
        drivers.push(d)
        return d
      },
      backoff: { initialMs: 1_000, maxMs: 30_000 },
    })
    ws.connect()
    drivers[0].close()

    vi.advanceTimersByTime(delayMs - 1)
    expect(drivers).toHaveLength(1)
    vi.advanceTimersByTime(1)
    expect(drivers).toHaveLength(2)
    ws.disconnect()
  })

  it('does not reconnect after explicit disconnect', async () => {
    const drivers: FakeDriver[] = []
    const ws = createDashboardWS({
      driver: () => {
        const d = new FakeDriver()
        drivers.push(d)
        return d
      },
      backoff: { initialMs: 5, maxMs: 20 },
    })
    ws.connect()
    drivers[0].open()
    ws.disconnect()
    await new Promise((r) => setTimeout(r, 30))
    expect(drivers).toHaveLength(1)
  })

  it('ignores malformed JSON without crashing', () => {
    const drv = new FakeDriver()
    const events: WSEvent[] = []
    const ws = createDashboardWS({
      driver: () => drv,
      onEvent: (e) => events.push(e),
    })
    ws.connect()
    drv.open()
    ws.setReady()
    drv.onMessage?.('{not json')
    expect(events).toEqual([])
    ws.disconnect()
  })
})

it('asks the backend for the topics that the caller names', async () => {
  useFakeSockets()
  const driver = browserDriver('/api/v1/ws', ['heartbeat', 'earthquake'])
  const received: string[] = []
  driver.onMessage = (data) => received.push(data)

  const { protocol, pathname, searchParams } = new URL(FakeSocket.latest.url)
  expect([protocol, pathname]).toEqual(['ws:', '/api/v1/ws'])
  expect(searchParams.get('topics')).toBe('heartbeat,earthquake')

  await FakeSocket.latest.push('heartbeat', { uptime: 5 })
  expect(received.map((data) => JSON.parse(data))).toEqual([
    { ch: 'heartbeat', data: { uptime: 5 }, ts: expect.any(String) },
  ])
})
