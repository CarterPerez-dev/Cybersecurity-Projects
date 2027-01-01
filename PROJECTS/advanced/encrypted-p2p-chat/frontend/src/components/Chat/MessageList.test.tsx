// ===================
// © AngelaMos | 2026
// MessageList.test.tsx
//
// Tests for what an open chat says about its history, and for keeping the place
//
// The component is rendered into a page in memory and shows what the real stores
// have. A test fills them the way message.service.ts does while it loads. Such a
// page has no layout, so for the tests about the place every message is 100
// pixels high and the list shows 500 of them. A test that turns the phone gives
// the messages another height and reports the new size.
//
// Tests:
//   It says that there are no messages only once it is known
//   Messages are shown at once, even if the first page is still missing
//   What failed stands under its own day, or under the nearest one that fits between
//     its neighbors, and what is being sent under the newest
//   Whoever is at the newest message stays there, also after one that failed and is
//     higher than the list, and when something below takes room from it
//   Whoever reads older messages keeps the place, whatever changes around it, and
//     also when the list gets another width, whether the one at the top was sent or not
//   Scrolling up asks for older messages, also again after that has failed
//
// Connects to:
//   MessageList.tsx - under test
//   messages.store.ts, rooms.store.ts - real, filled by the tests
// ===================
// @vitest-environment happy-dom

import { createSignal } from 'solid-js'
import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LOAD_OLDER_PAUSE } from '../../config'
import {
  addRoom,
  clearMessages,
  clearRooms,
  mergeMessages,
  replaceMessage,
  restoreMessages,
  setActiveRoom,
  setCatchingUp,
  setHasMore,
  setMessageStatus,
} from '../../stores'
import type { Message } from '../../types'
import { MessageList } from './MessageList'

const LOADING = 'LOADING MESSAGES'
const NOTHING_THERE = 'NO MESSAGES YET'
const BUBBLE_HEIGHT = 100
const LIST_HEIGHT = 500

const HELLO: Message = {
  id: 'hello',
  room_id: 'room',
  sender_id: 'bob',
  sender_username: 'bob',
  content: 'hello',
  status: 'delivered',
  created_at: '2026-01-01T00:00:00Z',
}

const UNSENT: Message = {
  ...HELLO,
  id: 'temp-1',
  sender_id: 'alice',
  content: 'never sent',
  status: 'failed',
}

const [isMoreThere, setMoreThere] = createSignal(false)
const [isLoadingOlder, setLoadingOlder] = createSignal(false)
const askForOlder = vi.fn()
const moved = vi.fn<(to: number) => void>()

let leave: () => void = () => undefined
let sizeChanged: () => void = () => undefined
let listHeight = LIST_HEIGHT
let bubbleHeight = BUBBLE_HEIGHT
let nameHeight = 0
const extraHeight = new Map<string, number>()
const gapAbove = new Map<string, number>()

class ScriptedResizeObserver {
  constructor(private readonly onChange: () => void) {}

  observe(element: Element): void {
    sizeChanged = () => {
      if (element === list()) this.onChange()
    }
  }

  disconnect(): void {
    sizeChanged = () => undefined
  }
}

function text(): string {
  return document.body.textContent
}

function at(minute: number): string {
  return new Date(Date.UTC(2026, 0, 1) + minute * 60_000).toISOString()
}

function numbered(from: number, to: number): Message[] {
  return Array.from({ length: to - from + 1 }, (_, index) => ({
    ...HELLO,
    id: `messages:${from + index}`,
    content: `message ${from + index}`,
    created_at: at(from + index),
  }))
}

function list(): Element {
  const element = document.querySelector('.overflow-y-auto')
  if (element === null) throw new Error('There is no list')
  return element
}

function bubbles(): Element[] {
  return [...list().querySelectorAll('[data-message-status]')]
}

function idOf(bubble: Element): string {
  return bubble.getAttribute('data-message-id') ?? ''
}

function heightOf(bubble: Element): number {
  const isNamed = bubble.querySelector('.text-orange') !== null
  const extra = extraHeight.get(idOf(bubble)) ?? 0
  return bubbleHeight + extra + (isNamed ? nameHeight : 0)
}

function endOf(some: Element[]): number {
  return some.reduce(
    (end, bubble) => end + (gapAbove.get(idOf(bubble)) ?? 0) + heightOf(bubble),
    0
  )
}

function giveLayout(): void {
  let position = 0
  listHeight = LIST_HEIGHT
  bubbleHeight = BUBBLE_HEIGHT
  nameHeight = 0
  extraHeight.clear()
  gapAbove.clear()
  const move = (to: number): number => {
    position = Math.max(0, Math.min(to, endOf(bubbles()) - listHeight))
    return position
  }
  Object.defineProperties(list(), {
    clientHeight: { get: () => listHeight },
    scrollHeight: { get: () => endOf(bubbles()) },
    scrollTop: { get: () => move(position), set: moved },
  })
  moved.mockImplementation(move)
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(
    function (this: Element) {
      const all = bubbles()
      const index = all.indexOf(this)
      if (index === -1) return new DOMRect(0, 0, 0, listHeight)
      const height = heightOf(this)
      const top = endOf(all.slice(0, index + 1)) - height - move(position)
      return new DOMRect(0, top, 0, height)
    }
  )
}

function resize(change: { bubbleHeight: number }): void {
  bubbleHeight = change.bubbleHeight
  sizeChanged()
}

function inView(): [content: string, top: number][] {
  return bubbles()
    .map((bubble): [Element, DOMRect] => [bubble, bubble.getBoundingClientRect()])
    .filter(([, { top, bottom }]) => bottom > 0 && top < listHeight)
    .map(([bubble, { top }]) => [
      bubble.querySelector('.font-placeholder')?.textContent ?? '',
      top,
    ])
}

function scrollTo(position: number): void {
  list().scrollTop = position
  list().dispatchEvent(new Event('scroll'))
}

beforeEach(() => {
  for (const id of ['room', 'other']) {
    addRoom({
      id,
      participants: [],
      updated_at: HELLO.created_at,
    } as never)
  }
  setActiveRoom('room')
  setMoreThere(false)
  setLoadingOlder(false)
  askForOlder.mockReset()
  vi.stubGlobal('ResizeObserver', ScriptedResizeObserver)
  leave = render(
    () => (
      <MessageList
        hasMore={isMoreThere()}
        loading={isLoadingOlder()}
        onLoadMore={askForOlder}
      />
    ),
    document.body.appendChild(document.createElement('div'))
  )
})

afterEach(() => {
  leave()
  clearMessages()
  clearRooms()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
  document.body.replaceChildren()
})

describe('an open chat', () => {
  it('says that it is loading until the first page is there', () => {
    expect(text()).toContain(LOADING)
    expect(text()).not.toContain(NOTHING_THERE)

    setHasMore('room', false)

    expect(text()).not.toContain(LOADING)
    expect(text()).toContain(NOTHING_THERE)
  })

  it('is not taken for loaded because another one is', () => {
    setHasMore('other', false)

    expect(text()).toContain(LOADING)
  })

  it('shows the messages it has while the first page is missing', () => {
    mergeMessages('room', [HELLO])

    expect(text()).toContain('hello')
    expect(text()).not.toContain(LOADING)
    expect(text()).not.toContain(NOTHING_THERE)
  })

  it('says only once that it is loading while it catches up', () => {
    setCatchingUp('room', true)

    expect(text()).toContain('LOADING WHAT YOU MISSED')
    expect(text()).not.toContain(LOADING)
  })

  it('has a line for every day, with the year if that is not this one', () => {
    vi.useFakeTimers({ now: new Date(2026, 5, 1), toFake: ['Date'] })
    const days = [new Date(2025, 11, 31, 23, 59), new Date(2026, 0, 1, 0, 0)]

    mergeMessages(
      'room',
      [...days, new Date(2026, 0, 1, 23, 59)].map((date, index) => ({
        ...HELLO,
        id: `messages:${index}`,
        content: `(${index})`,
        created_at: date.toISOString(),
      }))
    )

    expect(text()).toMatch(
      /Wed, Dec 31, 2025.*\(0\).*Thu, Jan 1[^,].*\(1\).*\(2\)/
    )
    expect(text().match(/Jan 1/g)).toHaveLength(1)
  })

  it('is not watched for its size any more once it was closed', () => {
    leave()

    expect(() => resize({ bubbleHeight: BUBBLE_HEIGHT })).not.toThrow()
  })
})

describe('a message that has not arrived', () => {
  const SENDING: Message = { ...UNSENT, status: 'sending', content: '(sending)' }
  const ARRIVED: Message = {
    ...HELLO,
    content: '(arrived)',
    created_at: new Date(2026, 0, 1, 12).toISOString(),
  }

  const daysAndMessages = () =>
    text().match(/[A-Z][a-z]{2} \d+(?=,|bob)|\(\w+\)/g)

  it('can be sent again or discarded if it failed', () => {
    mergeMessages('room', [UNSENT])

    expect(text()).toMatch(/never sent.*TRY AGAIN.*DISCARD/)
  })

  it.each([
    [
      'its own day',
      new Date(2026, 0, 2, 12),
      ['Jan 1', '(arrived)', 'Jan 2', '(failed)', '(too)', 'Jan 3', '(later)'],
    ],
    [
      'the day of the next message if the clock was ahead',
      new Date(2026, 0, 4),
      ['Jan 1', '(arrived)', 'Jan 3', '(failed)', '(too)', '(later)'],
    ],
    [
      'the day of the message before if the clock was behind',
      new Date(2025, 11, 30),
      ['Jan 1', '(arrived)', '(failed)', '(too)', 'Jan 3', '(later)'],
    ],
  ])('belongs to %s once it has failed', (_which, clock, expected) => {
    const failed: Message = {
      ...UNSENT,
      content: '(failed)',
      created_at: clock.toISOString(),
      written_after: ARRIVED.created_at,
    }
    mergeMessages('room', [
      failed,
      { ...failed, id: 'temp-2', content: '(too)' },
      {
        ...HELLO,
        id: 'later',
        content: '(later)',
        created_at: new Date(2026, 0, 3, 12).toISOString(),
      },
      ARRIVED,
    ])

    expect(daysAndMessages()).toEqual(expected)
  })

  it.each([
    ['today', new Date(2026, 0, 3), ['Jan 1', '(arrived)', 'Jan 3', '(sending)']],
    [
      'the day of the newest message if the clock is behind',
      new Date(2025, 11, 30),
      ['Jan 1', '(arrived)', '(sending)'],
    ],
  ])('belongs to %s while it is being sent', (_which, now, expected) => {
    vi.useFakeTimers({ now, toFake: ['Date'] })

    mergeMessages('room', [SENDING, ARRIVED])

    expect(daysAndMessages()).toEqual(expected)
  })
})

describe('somebody who reads the newest messages', () => {
  beforeEach(() => {
    giveLayout()
    mergeMessages('room', numbered(1, 50))
    expect(inView().at(-1)).toEqual(['message 50', 400])
  })

  it('sees every new one', () => {
    mergeMessages('room', numbered(51, 53))

    expect(inView().at(-1)).toEqual(['message 53', 400])
  })

  it('sees every new one after one that failed and is higher than the list', () => {
    extraHeight.set(UNSENT.id, LIST_HEIGHT)
    mergeMessages('room', [{ ...UNSENT, created_at: at(50.5) }])
    expect(inView()).toEqual([['never sent', -BUBBLE_HEIGHT]])

    mergeMessages('room', numbered(51, 53))

    expect(inView().slice(1)).toEqual([
      ['message 51', 200],
      ['message 52', 300],
      ['message 53', 400],
    ])
  })

  it('stays there when something below takes room from the list meanwhile', () => {
    mergeMessages('room', numbered(51, 51))
    listHeight = LIST_HEIGHT - BUBBLE_HEIGHT
    list().dispatchEvent(new Event('scroll'))
    sizeChanged()
    expect(inView().at(-1)).toEqual(['message 51', 300])

    mergeMessages('room', numbered(52, 52))

    expect(inView().at(-1)).toEqual(['message 52', 300])
  })

  it('stays there when the list gets another width', () => {
    resize({ bubbleHeight: 250 })
    expect(inView()).toEqual([
      ['message 49', 0],
      ['message 50', 250],
    ])

    resize({ bubbleHeight: 100 })
    expect(inView().at(-1)).toEqual(['message 50', 400])
  })
})

describe('somebody who reads older messages', () => {
  beforeEach(() => {
    giveLayout()
    mergeMessages('room', numbered(51, 100))
    scrollTo(4000)
    setMoreThere(true)
  })

  it('has the same message at the top when the list gets another width', () => {
    scrollTo(250)
    const before = inView()
    expect(before[0]).toEqual(['message 53', -50])

    resize({ bubbleHeight: 300 })
    expect(inView()[0]).toEqual(['message 53', -150])

    resize({ bubbleHeight: 100 })
    expect(inView()).toEqual(before)
  })

  it.each(['failed', 'sending'] as const)(
    'has the same message at the top also if that one is %s',
    (status) => {
      const minute = status === 'failed' ? 60.5 : 100.5
      const unsent = ['temp-1', 'temp-2', 'temp-3', 'temp-4', 'temp-5', 'temp-6']
      mergeMessages(
        'room',
        unsent.map((id, n) => ({
          ...UNSENT,
          id,
          status,
          content: `unsent ${n}`,
          created_at: at(minute + n / 100),
        }))
      )
      scrollTo(status === 'failed' ? 1010 : 5010)
      const before = inView()
      expect(before[0]).toEqual(['unsent 0', -10])

      for (const id of ['messages:61', 'temp-6']) extraHeight.set(id, 1500)
      sizeChanged()

      expect(inView()[0]).toEqual(['unsent 0', -10])
      extraHeight.clear()
      sizeChanged()
      expect(inView()).toEqual(before)
    }
  )

  it('keeps the distance from one that begins below the edge', () => {
    gapAbove.set('messages:61', 40)
    scrollTo(1010)
    expect(inView()[0]).toEqual(['message 61', 30])

    extraHeight.set('messages:61', 1500)
    sizeChanged()

    expect(inView()[0]).toEqual(['message 61', 30])
  })

  it('stays when the one at the top is sent again and the list gets higher', () => {
    mergeMessages('room', [{ ...UNSENT, created_at: at(60.5) }])
    scrollTo(1050)
    const [topmost, ...below] = inView()
    expect(topmost).toEqual(['never sent', -50])

    setMessageStatus('room', UNSENT.id, 'sending')
    listHeight += 50
    sizeChanged()

    expect(inView()).toEqual([['message 60', -50], ...below])
  })

  it('stays when one that fails goes above and a line takes room below', () => {
    const sending: Message = { ...UNSENT, status: 'sending' }
    mergeMessages('room', [{ ...sending, created_at: at(60.5) }])
    scrollTo(4540)
    const [topmost] = inView()
    expect(topmost).toEqual(['message 96', -40])

    setMessageStatus('room', UNSENT.id, 'failed')
    listHeight -= 50
    sizeChanged()

    expect(inView()[0]).toEqual(topmost)
  })

  it('does not ask for more because the list got wider', () => {
    resize({ bubbleHeight: 300 })
    scrollTo(300)
    askForOlder.mockClear()

    resize({ bubbleHeight: 50 })
    list().dispatchEvent(new Event('scroll'))

    expect(askForOlder).not.toHaveBeenCalled()
  })

  it.each<[string, () => void]>([
    ['even older ones arrive', () => mergeMessages('room', numbered(1, 50))],
    ['new ones arrive', () => mergeMessages('room', numbered(101, 103))],
    [
      'both arrive at the same time',
      () => mergeMessages('room', [...numbered(1, 50), ...numbered(101, 103)]),
    ],
    [
      'the one at the top changes',
      () => setMessageStatus('room', 'messages:53', 'read'),
    ],
  ])('keeps the place when %s', (_what, change) => {
    scrollTo(250)
    const before = inView()
    expect(before[0]).toEqual(['message 53', -50])

    change()

    expect(inView()).toEqual(before)
  })

  it('keeps the place when the one at the top loses the name above it', () => {
    nameHeight = 20
    scrollTo(60)
    const [topmost, ...below] = inView()
    expect(topmost).toEqual(['message 51', -60])

    mergeMessages('room', numbered(1, 50))

    expect(inView()).toEqual([['message 51', -40], ...below])
  })

  it('keeps the place that the browser has not reported yet', () => {
    scrollTo(250)
    list().scrollTop = 1250
    const before = inView()
    expect(before[0]).toEqual(['message 63', -50])

    mergeMessages('room', numbered(1, 50))

    expect(inView()).toEqual(before)
  })

  it.each<[string, () => void]>([
    [
      'it is discarded',
      () => restoreMessages('room', [], Number.NEGATIVE_INFINITY),
    ],
    ['it is sent again', () => setMessageStatus('room', UNSENT.id, 'sending')],
    ['it has arrived', () => replaceMessage(UNSENT.id, numbered(101, 101)[0])],
  ])('keeps the place below one that failed when %s', (_what, change) => {
    mergeMessages('room', [{ ...UNSENT, created_at: at(60.5) }])
    scrollTo(1050)
    const [topmost, ...below] = inView()
    expect(topmost).toEqual(['never sent', -50])
    expect(below[0]).toEqual(['message 61', 50])

    change()

    expect(inView().slice(-below.length)).toEqual(below)
  })

  it('keeps the place below one that is older than what is loaded', () => {
    mergeMessages('room', [{ ...UNSENT, created_at: at(0) }])
    scrollTo(50)
    const [topmost, ...below] = inView()
    expect(topmost).toEqual(['never sent', -50])

    mergeMessages('room', numbered(1, 50))

    expect(inView()).toEqual([['message 50', -50], ...below])
  })

  it('is not moved away when one at the top that is being sent has arrived', () => {
    const sending: Message = { ...UNSENT, status: 'sending' }
    const waiting = numbered(1, 8).map(({ id }) => ({ ...sending, id }))
    mergeMessages('room', waiting)
    scrollTo(5100)
    expect(inView()[0]).toEqual(['never sent', 0])
    moved.mockClear()

    replaceMessage(waiting[0].id, numbered(101, 101)[0])

    expect(moved).not.toHaveBeenCalled()
  })

  it('is not held up while scrolling when nothing above them changes', () => {
    scrollTo(250)
    moved.mockClear()

    mergeMessages('room', numbered(101, 103))

    expect(moved).not.toHaveBeenCalled()
  })

  it('keeps the place at the very top', () => {
    scrollTo(0)
    expect(inView()[0]).toEqual(['message 51', 0])

    mergeMessages('room', numbered(1, 50))

    expect(inView()[0]).toEqual(['message 51', 0])
  })

  it('gets to the oldest one that is left if theirs is taken away', () => {
    scrollTo(250)

    restoreMessages('room', [], Date.parse(numbered(80, 80)[0].created_at))

    expect(inView()[0]).toEqual(['message 80', -50])
  })

  it('gets more of them near the top', () => {
    scrollTo(100)
    expect(askForOlder).not.toHaveBeenCalled()

    scrollTo(99)

    expect(askForOlder).toHaveBeenCalledTimes(1)
  })

  it.each<[string, () => void]>([
    ['there are no more', () => setMoreThere(false)],
    ['they are loading already', () => setLoadingOlder(true)],
  ])('does not ask for more if %s', (_why, prepare) => {
    prepare()

    scrollTo(0)

    expect(askForOlder).not.toHaveBeenCalled()
  })

  it('sees that more are loading, and nothing moves because of it', () => {
    setLoadingOlder(true)

    const spinner = document.querySelector('[aria-label=Loading]')
    expect(spinner).not.toBeNull()
    expect(list().contains(spinner)).toBe(false)
  })

  it.each<[string, () => void]>([
    [
      'loading them has failed',
      () => {
        scrollTo(0)
        setLoadingOlder(true)
        setLoadingOlder(false)
      },
    ],
    [
      'the server says only then that there are more',
      () => {
        setMoreThere(false)
        scrollTo(0)
        setMoreThere(true)
      },
    ],
  ])('can scroll up at the very top a moment after %s', (_what, happen) => {
    vi.useFakeTimers()
    happen()
    askForOlder.mockClear()
    vi.advanceTimersByTime(LOAD_OLDER_PAUSE - 1)
    expect(list().scrollTop).toBe(0)

    vi.advanceTimersByTime(1)
    expect(list().scrollTop).toBeGreaterThan(0)
    list().dispatchEvent(new Event('scroll'))
    expect(askForOlder).not.toHaveBeenCalled()

    scrollTo(0)
    expect(askForOlder).toHaveBeenCalledTimes(1)
  })

  it('waits for a whole moment after the last attempt', () => {
    vi.useFakeTimers()
    scrollTo(0)

    for (const _attempt of ['first', 'second']) {
      setLoadingOlder(true)
      setLoadingOlder(false)
      vi.advanceTimersByTime(LOAD_OLDER_PAUSE - 1)
    }

    expect(list().scrollTop).toBe(0)
  })

  it('stays where they are if that is not the very top', () => {
    vi.useFakeTimers()
    scrollTo(50)
    setLoadingOlder(true)
    setLoadingOlder(false)

    vi.advanceTimersByTime(LOAD_OLDER_PAUSE)

    expect(list().scrollTop).toBe(50)
  })
})
