// ===================
// © AngelaMos | 2026
// websocket-manager.test.ts
//
// Tests for what the connection does with messages when it fails
//
// The socket is a stand-in that a test opens, answers for and cuts off. With
// fake timers, the pauses between two attempts take no time.
//
// Tests:
//   A message is sent again until the server confirms or refuses it
//   Typing, presence and receipts are not kept while there is no connection
//   When nothing will be sent any more, every waiting message is reported
//   With too many connections, it goes on trying and does not repeat itself
//   The pause between two attempts grows until the server has said something
//
// Connects to:
//   websocket-manager.ts - under test
//   config.ts - the pauses
// ===================

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  WS_HEARTBEAT_INTERVAL,
  WS_MAX_RECONNECT_DELAY,
  WS_RECONNECT_DELAY,
} from '../config'
import type { WSOutgoingEncryptedMessage, WSOutgoingMessage } from '../types'
import { $connectionStatus, wsManager } from './websocket-manager'

const CONNECTION_LOST = 1006
const SESSION_ENDED = 4401

class FakeSocket {
  static readonly OPEN = 1
  static opened: FakeSocket[] = []

  readyState = 0
  readonly sent: WSOutgoingMessage[] = []
  onopen: () => void = () => undefined
  onmessage: (event: { data: string }) => void = () => undefined
  onclose: (event: { code: number }) => void = () => undefined

  constructor() {
    FakeSocket.opened.push(this)
  }

  send(frame: string): void {
    if (this.readyState !== FakeSocket.OPEN) throw new Error('not open')
    this.sent.push(JSON.parse(frame) as WSOutgoingMessage)
  }

  close(): void {
    this.readyState = 3
  }

  accept(): this {
    this.readyState = FakeSocket.OPEN
    this.onopen()
    return this
  }

  answer(message: object): void {
    this.onmessage({ data: JSON.stringify(message) })
  }

  cutOff(code = CONNECTION_LOST): void {
    this.readyState = 3
    this.onclose({ code })
  }

  get messages(): string[] {
    return this.sent.flatMap((frame) =>
      frame.type === 'encrypted_message' ? [frame.temp_id] : []
    )
  }
}

const events = {
  onConnected: vi.fn(),
  onMessage: vi.fn(),
  onNotSent: vi.fn(),
  onSessionEnded: vi.fn(),
}

function newest(): FakeSocket {
  const socket = FakeSocket.opened.at(-1)
  if (socket === undefined) throw new Error('No connection was made')
  return socket
}

function connect(): FakeSocket {
  wsManager.start(events)
  return newest().accept()
}

function reconnect(): FakeSocket {
  vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY)
  return newest().accept()
}

function message(temp_id: string): WSOutgoingEncryptedMessage {
  return {
    type: 'encrypted_message',
    recipient_id: 'bob',
    room_id: 'room',
    temp_id,
    ciphertext: `sealed ${temp_id}`,
    nonce: 'nonce',
    header: '{}',
    sender_identity: 'own identity',
    recipient_identity: 'identity',
  }
}

function confirmationOf(temp_id: string): object {
  return {
    type: 'message_sent',
    temp_id,
    message_id: `stored ${temp_id}`,
    room_id: 'room',
    created_at: '2026-01-01T00:00:00Z',
  }
}

function refusalOf(temp_id: string): object {
  return {
    type: 'error',
    error_code: 'rate_limited',
    error_message: 'Sending too fast',
    details: { temp_id },
  }
}

const TOO_MANY_TABS = {
  type: 'error',
  error_code: 'max_connections',
  error_message: 'This account has 5 open connections already',
  details: null,
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('WebSocket', FakeSocket)
  vi.stubGlobal('window', { location: { href: 'https://chat.example/chat' } })
  FakeSocket.opened = []
})

afterEach(() => {
  wsManager.stop()
  vi.clearAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('a message the server has not answered', () => {
  it('is sent again after every lost connection, exactly as it was', () => {
    const first = connect()
    wsManager.send(message('one'))
    first.cutOff()

    for (let attempt = 0; attempt < 3; attempt++) {
      const next = reconnect()
      expect(next.sent).toEqual([message('one')])
      next.cutOff()
    }
    expect(events.onNotSent).not.toHaveBeenCalled()
  })

  it('goes out with the next connection when there was none, in order', () => {
    connect().cutOff()
    for (const id of ['one', 'two', 'three']) wsManager.send(message(id))

    expect(reconnect().messages).toEqual(['one', 'two', 'three'])
  })

  it('goes out before the app hears that it is connected', () => {
    connect().cutOff()
    wsManager.send(message('one'))
    let sentBefore: string[] = []
    events.onConnected.mockImplementationOnce(() => {
      sentBefore = newest().messages
    })

    reconnect()

    expect(sentBefore).toEqual(['one'])
  })

  it.each([
    ['confirmed', confirmationOf],
    ['refused', refusalOf],
  ])('is forgotten once it was %s', (_how, answerTo) => {
    const socket = connect()
    wsManager.send(message('answered'))
    wsManager.send(message('waiting'))

    socket.answer(answerTo('answered'))
    socket.cutOff()

    expect(events.onMessage).toHaveBeenCalledWith(answerTo('answered'))
    expect(reconnect().messages).toEqual(['waiting'])
  })

  it('is not mixed up with one that another tab has sent', () => {
    const socket = connect()
    wsManager.send(message('mine'))

    socket.answer(confirmationOf('from another tab'))
    socket.cutOff()

    expect(reconnect().messages).toEqual(['mine'])
  })
})

describe('what only matters at the moment', () => {
  it.each([
    { type: 'typing', room_id: 'room', is_typing: true },
    { type: 'presence', status: 'away' },
    { type: 'receipt', message_id: 'read' },
  ] as const)('is not kept for the next connection ($type)', (frame) => {
    const socket = connect()
    wsManager.send(frame)
    expect(socket.sent).toEqual([frame])

    socket.cutOff()
    wsManager.send(frame)

    expect(reconnect().sent).toEqual([])
  })
})

describe('when nothing will be sent any more', () => {
  it('reports what was waiting as the chat is left', () => {
    connect()
    wsManager.send(message('one'))

    wsManager.stop()

    expect(events.onNotSent.mock.calls).toEqual([['one']])
    vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY)
    expect(FakeSocket.opened).toHaveLength(1)
    expect(connect().sent).toEqual([])
  })

  it('does not take a message before the chat is open again', () => {
    connect()
    wsManager.stop()

    expect(wsManager.send(message('late'))).toBe(false)

    expect(connect().sent).toEqual([])
  })

  it('reports what was waiting before it says that the session ended', () => {
    const socket = connect()
    wsManager.send(message('one'))
    events.onSessionEnded.mockImplementationOnce(() =>
      expect(events.onNotSent.mock.calls).toEqual([['one']])
    )

    socket.cutOff(SESSION_ENDED)

    expect(events.onSessionEnded).toHaveBeenCalledTimes(1)
    vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY)
    expect(FakeSocket.opened).toHaveLength(1)
  })
})

describe('an account that is open in too many tabs', () => {
  function turnedAway(): FakeSocket {
    const socket = connect()
    wsManager.send(message('one'))
    socket.answer(TOO_MANY_TABS)
    socket.cutOff(1000)
    return socket
  }

  function turnedAwayAgain(): void {
    vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY)
    newest().accept().answer(TOO_MANY_TABS)
  }

  it('reports what was waiting, and tries again after the longest pause', () => {
    turnedAway()

    expect(events.onNotSent.mock.calls).toEqual([['one']])
    expect($connectionStatus.get()).toBe('disconnected')
    vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY - 1)
    expect(FakeSocket.opened).toHaveLength(1)
    vi.advanceTimersByTime(1)
    expect(FakeSocket.opened).toHaveLength(2)
  })

  it('is connected again as soon as there is room, however long that takes', () => {
    turnedAway()
    for (let attempt = 0; attempt < 10; attempt++) turnedAwayAgain()

    const socket = reconnect()
    wsManager.send(message('two'))

    expect($connectionStatus.get()).toBe('connected')
    expect(socket.messages).toEqual(['two'])
  })

  it('says so once, and not with every attempt', () => {
    turnedAway()
    turnedAwayAgain()
    turnedAwayAgain()

    expect(events.onMessage.mock.calls).toEqual([[TOO_MANY_TABS]])
  })

  it('says so again when there was room in between', () => {
    turnedAway()
    const socket = reconnect()
    socket.answer({ type: 'heartbeat' })
    socket.cutOff()
    events.onMessage.mockClear()

    turnedAwayAgain()

    expect(events.onMessage.mock.calls).toEqual([[TOO_MANY_TABS]])
  })

  it('says so again after the chat was left and opened', () => {
    turnedAway()
    wsManager.stop()
    events.onMessage.mockClear()

    connect().answer(TOO_MANY_TABS)

    expect(events.onMessage.mock.calls).toEqual([[TOO_MANY_TABS]])
  })

  it('tries at once with the next message, and says so if that one is lost', () => {
    turnedAway()
    events.onMessage.mockClear()

    expect(wsManager.send(message('two'))).toBe(true)
    const next = newest().accept()

    expect(FakeSocket.opened).toHaveLength(2)
    expect(next.messages).toEqual(['two'])
    next.answer(TOO_MANY_TABS)
    expect(events.onNotSent.mock.calls).toEqual([['one'], ['two']])
    expect(events.onMessage.mock.calls).toEqual([[TOO_MANY_TABS]])
  })

  it('has one connection, however many messages somebody writes', () => {
    turnedAway()

    wsManager.send(message('two'))
    wsManager.send(message('three'))
    const socket = newest().accept()
    wsManager.send(message('four'))
    vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY)

    expect(FakeSocket.opened).toHaveLength(2)
    expect(socket.messages).toEqual(['two', 'three', 'four'])
  })

  it('does not try earlier because somebody is only typing', () => {
    turnedAway()

    wsManager.send({ type: 'typing', room_id: 'room', is_typing: true })

    expect(FakeSocket.opened).toHaveLength(1)
  })

  it('does not try again once the chat was left', () => {
    turnedAway()

    wsManager.stop()
    vi.advanceTimersByTime(WS_MAX_RECONNECT_DELAY)

    expect(FakeSocket.opened).toHaveLength(1)
  })
})

describe('the connection', () => {
  function waitForNext(): number {
    const before = FakeSocket.opened.length
    let waited = 0
    while (FakeSocket.opened.length === before) {
      vi.advanceTimersByTime(WS_RECONNECT_DELAY)
      waited += WS_RECONNECT_DELAY
    }
    return waited
  }

  it.each<[string, (socket: FakeSocket) => void]>([
    ['cannot be made', (socket) => socket.cutOff()],
    [
      'is lost before the server has said anything',
      (socket) => socket.accept().cutOff(),
    ],
  ])('waits longer every time that it %s', (_how, fail) => {
    connect().cutOff()

    const waits = Array.from({ length: 8 }, () => {
      const waited = waitForNext()
      fail(newest())
      return waited
    })

    expect(waits).toEqual(
      [1, 2, 4, 8, 16, 30, 30, 30].map((n) => n * WS_RECONNECT_DELAY)
    )
  })

  it.each(['heartbeat', 'from the future'])(
    'starts over with the short pause once the server has said something (%s)',
    (type) => {
      connect().cutOff()
      for (let failure = 0; failure < 5; failure++) {
        waitForNext()
        newest().cutOff()
      }
      waitForNext()

      const socket = newest().accept()
      socket.answer({ type })
      socket.cutOff()

      expect(waitForNext()).toBe(WS_RECONNECT_DELAY)
    }
  )

  it('shows the server every 30 seconds that it is still there', () => {
    const socket = connect()

    vi.advanceTimersByTime(2 * WS_HEARTBEAT_INTERVAL)

    expect(socket.sent).toEqual([{ type: 'heartbeat' }, { type: 'heartbeat' }])
  })

  it('passes over what this version does not understand', () => {
    const socket = connect()

    socket.answer({ type: 'from the future' })
    socket.answer(confirmationOf('one'))

    expect(events.onMessage.mock.calls).toEqual([[confirmationOf('one')]])
  })
})
