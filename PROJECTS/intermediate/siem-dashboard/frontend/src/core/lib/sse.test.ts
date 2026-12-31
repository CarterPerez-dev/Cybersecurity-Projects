// ===================
// ©AngelaMos | 2026
// sse.test.ts
//
// Tests for reading a live stream and for keeping it open
//
// The readEvents tests build a response body from chunks, down to one byte
// at a time. The followStream tests replace fetch and the timers, so each
// one decides what the server answers and when the clock moves.
//
// Tests:
//   readEvents - keepalives, an event in pieces, an event that was cut off
//   followStream - token header, Last-Event-ID, ended session
//   Reconnecting - at once after a long stream, later after any other
//
// Connects to:
//   sse.ts - readEvents and followStream under test
// ===================

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { followStream, readEvents } from './sse'

function streamOf(...chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder()
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk))
      controller.close()
    },
  })
}

function streamInProgress() {
  const { readable, writable } = new TransformStream<Uint8Array>()
  return { body: readable, end: () => void writable.close() }
}

function respond(...chunks: string[]): Response {
  return new Response(streamOf(...chunks), { status: 200 })
}

async function collect(stream: ReadableStream<Uint8Array>) {
  const events = []
  for await (const event of readEvents(stream)) events.push(event)
  return events
}

async function eventsIn(...chunks: string[]) {
  return await collect(streamOf(...chunks))
}

describe('reading events', () => {
  it('reads the id and data of every event and skips keepalives', async () => {
    expect(
      await eventsIn(
        ': keepalive\n\nid: 1-0\nevent: log\ndata: {"a": 1}\n\n',
        ': keepalive\n\nid: 2-0\nevent: log\ndata: {"a": 2}\n\n'
      )
    ).toEqual([
      { id: '1-0', data: '{"a": 1}' },
      { id: '2-0', data: '{"a": 2}' },
    ])
  })

  it('puts an event back together that arrives in pieces', async () => {
    const bytes = new TextEncoder().encode('id: 1-0\ndata: "é: é"\n\n')
    const oneByteAtATime = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const byte of bytes) controller.enqueue(Uint8Array.of(byte))
        controller.close()
      },
    })
    expect(await collect(oneByteAtATime)).toEqual([{ id: '1-0', data: '"é: é"' }])
  })

  it('drops an event that was cut off', async () => {
    expect(await eventsIn('id: 1-0\ndata: {"a"')).toEqual([])
  })
})

describe('following a stream', () => {
  const request = vi.fn<typeof fetch>()
  const abort = { controller: new AbortController() }

  beforeEach(() => {
    vi.useFakeTimers()
    vi.stubGlobal('fetch', request)
    vi.spyOn(console, 'warn').mockReturnValue()
    abort.controller = new AbortController()
  })

  afterEach(() => {
    abort.controller.abort()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    request.mockReset()
  })

  function follow() {
    const seen: unknown[] = []
    const connected: boolean[] = []
    const onSessionEnded = vi.fn()
    void followStream('/stream', 'the-token', abort.controller.signal, {
      onConnected: (value) => connected.push(value),
      onEvent: (data) => seen.push(data),
      onSessionEnded,
    })
    return { seen, connected, onSessionEnded }
  }

  function headersOf(call: number): Record<string, string> {
    return request.mock.calls[call][1]?.headers as Record<string, string>
  }

  it('sends the token as a header and never in the address', async () => {
    request.mockResolvedValue(respond())
    follow()
    await vi.advanceTimersByTimeAsync(0)
    expect(request.mock.calls[0][0]).toBe('/stream')
    expect(headersOf(0).Authorization).toBe('Bearer the-token')
  })

  it('continues after the last event it saw', async () => {
    request.mockResolvedValueOnce(respond('id: 7-0\ndata: "first"\n\n'))
    request.mockResolvedValueOnce(respond('id: 8-0\ndata: "second"\n\n'))
    request.mockReturnValue(new Promise(() => undefined))
    const { seen } = follow()
    await vi.advanceTimersByTimeAsync(3000)

    expect(headersOf(0)).not.toHaveProperty('Last-Event-ID')
    expect(headersOf(1)['Last-Event-ID']).toBe('7-0')
    expect(seen).toEqual(['first', 'second'])
  })

  it('waits before it tries again when the server is unreachable', async () => {
    request.mockRejectedValue(new TypeError('offline'))
    const { connected } = follow()
    await vi.advanceTimersByTimeAsync(2999)
    expect(request).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(request).toHaveBeenCalledTimes(2)
    expect(connected).not.toContain(true)
  })

  it('connects again at once after a stream that lasted', async () => {
    const stream = streamInProgress()
    request.mockResolvedValueOnce(new Response(stream.body))
    request.mockReturnValue(new Promise(() => undefined))
    const { connected } = follow()
    await vi.advanceTimersByTimeAsync(3001)
    expect(request).toHaveBeenCalledTimes(1)

    stream.end()
    await vi.advanceTimersByTimeAsync(0)
    expect(request).toHaveBeenCalledTimes(2)
    expect(connected).toEqual([true])
  })

  it('waits after a stream that ended as soon as it began', async () => {
    request.mockResolvedValueOnce(respond())
    request.mockReturnValue(new Promise(() => undefined))
    const { connected } = follow()
    await vi.advanceTimersByTimeAsync(2999)
    expect(request).toHaveBeenCalledTimes(1)
    expect(connected).toEqual([true, false])
    await vi.advanceTimersByTimeAsync(1)
    expect(request).toHaveBeenCalledTimes(2)
  })

  it('is not connected while the server refuses live updates', async () => {
    const stream = streamInProgress()
    request.mockResolvedValueOnce(new Response(stream.body))
    request.mockResolvedValueOnce(new Response(null, { status: 503 }))
    request.mockResolvedValueOnce(new Response(streamInProgress().body))
    const { connected } = follow()
    await vi.advanceTimersByTimeAsync(3001)

    stream.end()
    await vi.advanceTimersByTimeAsync(2999)
    expect(connected).toEqual([true, false])
    await vi.advanceTimersByTimeAsync(1)
    expect(connected).toEqual([true, false, true])
  })

  it('stops and reports it when the session has ended', async () => {
    request.mockResolvedValue(new Response(null, { status: 401 }))
    const { onSessionEnded } = follow()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(onSessionEnded).toHaveBeenCalledOnce()
    expect(request).toHaveBeenCalledOnce()
  })
})
