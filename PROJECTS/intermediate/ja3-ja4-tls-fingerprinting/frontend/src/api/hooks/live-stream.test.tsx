// ===================
// ©AngelaMos | 2026
// live-stream.test.tsx
//
// Tests for when the live stream is opened again, and for what it counts
//
// Wire stands in for the EventSource of the browser, and each test drives it by
// hand on a fake clock. The first six messages of the recording are all that
// one connection gives away, and they have to count as six fingerprints.
//
// Tests:
//   A refused stream is opened again, after a wait that doubles up to a limit
//   A stream that broke is left to the browser
//   The scope page counts the fingerprints and not the connections
//   Nothing is opened any more once the panel is gone
//
// Connects to:
//   index.ts (hooks) - has useLiveStream
//   index.tsx (scope) - shows the count
//   stream.jsonl - the recorded messages
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LIVE } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { Component as ScopePage } from '@/pages/scope'
import recording from '../types/recorded/stream.jsonl?raw'
import { useLiveStream } from '.'

const CONNECTING = 0
const OPEN = 1
const CLOSED = 2

const ONE_CONNECTION = recording.split('\n').slice(0, 6)

class Wire {
  static readonly CLOSED = CLOSED
  static opened: Wire[] = []

  readyState = CONNECTING
  onopen?: () => void
  onerror?: () => void
  onmessage?: (event: { data: string }) => void

  constructor() {
    Wire.opened.push(this)
  }

  answers(): void {
    this.readyState = OPEN
    this.onopen?.()
  }

  says(data: string): void {
    this.onmessage?.({ data })
  }

  breaks(): void {
    this.readyState = CONNECTING
    this.onerror?.()
  }

  isRefused(): void {
    this.readyState = CLOSED
    this.onerror?.()
  }

  close(): void {
    this.readyState = CLOSED
  }
}

function Panel(): string {
  return useLiveStream().connected ? 'up' : 'down'
}

let root: Root

const stream = (): Wire => Wire.opened[Wire.opened.length - 1]
const wait = (ms: number): void =>
  act(() => {
    vi.advanceTimersByTime(ms)
  })

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  vi.stubGlobal('EventSource', Wire)
  vi.useFakeTimers()
  Wire.opened = []
  root = createRoot(document.body.appendChild(document.createElement('div')))
  act(() => root.render(<Panel />))
  act(() => stream().answers())
  expect(document.body.textContent).toBe('up')
})

afterEach(() => {
  act(() => root.unmount())
  document.body.replaceChildren()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('the live stream', () => {
  it('is opened again after a proxy refused it', () => {
    act(() => stream().isRefused())
    expect(document.body.textContent).toBe('down')

    wait(LIVE.REOPEN_MIN_MS)
    expect(Wire.opened).toHaveLength(2)
    act(() => stream().answers())
    expect(document.body.textContent).toBe('up')
  })

  it('waits longer after every refusal, up to a limit', () => {
    const doubling = [1, 2, 4, 8, 16].map((n) => n * LIVE.REOPEN_MIN_MS)
    const longest = [LIVE.REOPEN_MAX_MS, LIVE.REOPEN_MAX_MS]
    for (const delay of [...doubling, ...longest]) {
      const { length } = Wire.opened
      act(() => stream().isRefused())
      wait(delay - 1)
      expect(Wire.opened).toHaveLength(length)
      wait(1)
      expect(Wire.opened).toHaveLength(length + 1)
    }

    const { length } = Wire.opened
    act(() => stream().answers())
    act(() => stream().isRefused())
    wait(LIVE.REOPEN_MIN_MS)
    expect(Wire.opened).toHaveLength(length + 1)
  })

  it('leaves a connection that broke to the browser', () => {
    act(() => stream().breaks())
    expect(document.body.textContent).toBe('down')

    wait(LIVE.REOPEN_MAX_MS)
    expect(Wire.opened).toHaveLength(1)
  })

  it('is counted in fingerprints, of which a connection has several', () => {
    apiClient.defaults.adapter = () => new Promise(() => {})
    act(() =>
      root.render(
        <QueryClientProvider client={queryClient}>
          <ScopePage />
        </QueryClientProvider>
      )
    )
    act(() => {
      stream().answers()
      for (const message of ONE_CONNECTION) stream().says(message)
    })

    expect(document.body.textContent).toContain('6 fingerprints')
    expect(document.body.textContent).toContain('6fingerprintsseen this session')
  })

  it('stays closed once nobody is watching', () => {
    act(() => stream().isRefused())
    act(() => root.render(null))

    wait(LIVE.REOPEN_MAX_MS)
    expect(Wire.opened).toHaveLength(1)
  })
})
