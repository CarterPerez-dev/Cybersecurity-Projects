// ===================
// ©AngelaMos | 2026
// sse.ts
//
// Server-Sent Events over fetch
//
// The browser's own EventSource cannot send headers, so using it would put
// the session token into the URL and from there into access logs. fetch can
// send the header, and the format is simple enough to parse here.
//
// Key exports:
//   followStream - keeps a stream open and calls back for every event
//   readEvents - parses the body of one SSE response
//
// Connects to:
//   useEventStream.ts - the React hook on top of followStream
// ===================

import { HTTP_STATUS } from '@/config'

const RECONNECT_DELAY = 3000

export interface ServerEvent {
  id: string
  data: string
}

interface StreamHandlers {
  onConnected: (connected: boolean) => void
  onEvent: (data: unknown) => void
  onSessionEnded: () => void
}

export async function* readEvents(
  body: ReadableStream<Uint8Array>
): AsyncGenerator<ServerEvent> {
  const reader = body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''

  while (true) {
    const { done, value } = await reader.read()
    if (done) return

    buffer += decoder.decode(value, { stream: true })
    const frames = buffer.split('\n\n')
    buffer = frames.pop() ?? ''
    for (const frame of frames) {
      const fields = new Map(
        frame.split('\n').map((line) => {
          const colon = line.indexOf(': ')
          return [line.slice(0, colon), line.slice(colon + 2)] as const
        })
      )
      const data = fields.get('data')
      if (data !== undefined) yield { id: fields.get('id') ?? '', data }
    }
  }
}

/**
 * Reconnects until aborted, naming the last event it saw so that nothing
 * is missed in between. The server ends a healthy stream every few minutes
 * to check the session again, so one that lasted a while reconnects at once
 */
export async function followStream(
  url: string,
  token: string,
  signal: AbortSignal,
  handlers: StreamHandlers
): Promise<void> {
  let lastId = ''

  while (!signal.aborted) {
    const startedAt = performance.now()
    let endedNormally = false
    try {
      const response = await fetch(url, {
        signal,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(lastId !== '' && { 'Last-Event-ID': lastId }),
        },
      })
      if (response.status === HTTP_STATUS.UNAUTHORIZED) {
        handlers.onSessionEnded()
        return
      }
      if (response.ok && response.body !== null) {
        handlers.onConnected(true)
        for await (const event of readEvents(response.body)) {
          lastId = event.id
          handlers.onEvent(JSON.parse(event.data))
        }
        endedNormally = performance.now() - startedAt > RECONNECT_DELAY
      }
    } catch (error) {
      if (signal.aborted) return
      console.warn('Live updates were interrupted', error)
    }

    if (!endedNormally) {
      handlers.onConnected(false)
      await new Promise((resolve) => setTimeout(resolve, RECONNECT_DELAY))
    }
  }
}
