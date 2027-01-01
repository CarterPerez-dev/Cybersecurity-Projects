// ===================
// © AngelaMos | 2026
// ChatInput.test.tsx
//
// Tests for writing a message, and for what the other person sees of it
//
// The component is rendered into a page in memory. The connection hands its
// typing notices, half a second late, to the store that the screen of the other
// person reads.
//
// Tests:
//   The notice stays for as long as somebody types, fast or slowly
//   It goes after a pause, after sending, and when the chat is left
//   It also goes when the connection is lost, and comes back with it
//   The text is handed over without the blanks around it, unless it is too long
//
// Connects to:
//   ChatInput.tsx - under test
//   typing.store.ts - real, as the screen at the other end
//   config.ts - how long a notice lasts, and the length of a message
// ===================
// @vitest-environment happy-dom

import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  MESSAGE_MAX_LENGTH,
  TYPING_PAUSE,
  TYPING_REPEAT,
  TYPING_TIMEOUT,
} from '../../config'
import {
  $activeRoomTypingUsernames,
  clearAllTyping,
  setActiveRoom,
  setUserTyping,
} from '../../stores'
import type { WSOutgoingMessage } from '../../types'
import { ChatInput } from './ChatInput'

const LATENCY = 500
const MINUTE = 60_000

const notices = vi.hoisted((): boolean[] => [])
const connection = vi.hoisted(() => ({ isLost: false }))

vi.mock('../../websocket', () => ({
  wsManager: {
    send: (frame: WSOutgoingMessage) => {
      if (frame.type !== 'typing' || connection.isLost) return
      notices.push(frame.is_typing)
      setTimeout(
        () => setUserTyping(frame.room_id, 'bob', 'bob', frame.is_typing),
        LATENCY
      )
    },
  },
}))

const sent = vi.fn()
let leave: () => void

function field(): HTMLInputElement {
  const input = document.querySelector('input')
  if (input === null) throw new Error('There is no field')
  return input
}

function type(text: string): void {
  field().value = text
  field().dispatchEvent(new Event('input', { bubbles: true }))
}

function press(key: string): void {
  field().dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))
}

function whoIsTyping(): string[] {
  return $activeRoomTypingUsernames.get()
}

beforeEach(() => {
  vi.useFakeTimers()
  notices.length = 0
  connection.isLost = false
  sent.mockClear()
  setActiveRoom('room')
  leave = render(
    () => <ChatInput roomId="room" onSend={sent} />,
    document.body.appendChild(document.createElement('div'))
  )
})

afterEach(() => {
  leave()
  document.body.replaceChildren()
  clearAllTyping()
  vi.useRealTimers()
})

describe('somebody who types', () => {
  it.each([100, 700, TYPING_PAUSE - 1])(
    'is shown until they stop, with %i ms between two keys',
    (between) => {
      type('a')
      vi.advanceTimersByTime(LATENCY)

      for (let passed = 0; passed < MINUTE; passed += between) {
        expect(whoIsTyping()).toEqual(['bob'])
        type(`${field().value}a`)
        vi.advanceTimersByTime(between)
      }

      vi.advanceTimersByTime(TYPING_PAUSE + LATENCY)
      expect(whoIsTyping()).toEqual([])
    }
  )

  it('tells it to the server every other second at most', () => {
    for (let passed = 0; passed < MINUTE; passed += 100) {
      type('a')
      vi.advanceTimersByTime(100)
    }

    expect(notices.length).toBeLessThanOrEqual(31)
  })

  it('is not shown any more once the message is sent', () => {
    type('hello')
    press('Enter')
    vi.advanceTimersByTime(MINUTE)

    expect(notices).toEqual([true, false])
    expect(whoIsTyping()).toEqual([])
  })

  it('is forgotten when the connection is lost, and shown again after', () => {
    const typeFor = (time: number) => {
      for (let passed = 0; passed < time; passed += 100) {
        type('a')
        vi.advanceTimersByTime(100)
      }
    }
    typeFor(LATENCY)
    expect(whoIsTyping()).toEqual(['bob'])

    connection.isLost = true
    typeFor(TYPING_TIMEOUT)
    expect(whoIsTyping()).toEqual([])

    connection.isLost = false
    typeFor(TYPING_REPEAT + LATENCY)
    expect(whoIsTyping()).toEqual(['bob'])
  })

  it('is not shown any more once the chat is left', () => {
    type('hello')
    leave()
    vi.advanceTimersByTime(MINUTE)

    expect(notices).toEqual([true, false])
    expect(whoIsTyping()).toEqual([])
  })
})

describe('a message', () => {
  it('is handed over without the blanks around it', () => {
    type('  hello  ')
    press('Enter')

    expect(sent.mock.calls).toEqual([['hello']])
    expect(field().value).toBe('')
  })

  it.each(['   ', 'x'.repeat(MESSAGE_MAX_LENGTH + 1)])(
    'stays in the field when it is only blanks, or too long',
    (text) => {
      type(text)
      press('Enter')

      expect(sent).not.toHaveBeenCalled()
      expect(field().value).toBe(text)
    }
  )
})
