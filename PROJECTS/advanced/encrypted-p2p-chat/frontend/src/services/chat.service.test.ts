// ===================
// © AngelaMos | 2026
// chat.service.test.ts
//
// Tests for what happens while the chat page is open
//
// The connection, the encryption and the services that load and send are
// replaced. Each of them writes down that it was called, so a test can compare
// the order. A test plays the server by calling what the chat page has passed to
// the connection.
//
// Tests:
//   Whatever was missed is loaded with every connection, the open chat first
//   Old prekeys go last, and only if everything unread could be loaded
//   What fails is tried again until it works, or until the chat is left
//   Every outage is announced once, and every chat that cannot be opened
//   What the server could not do is said once and made up for, less and less often if
//     that never helps
//   Messages that were not sent are marked, and an ended session signs out
//   What the other tabs of the account do is followed while the chat is open
//   The server hears whether somebody is looking, and new keys bring a warning, each
//     time that they change
//
// Connects to:
//   chat.service.ts - under test
//   rooms.store.ts, ui.store.ts, auth.store.ts - real, and so are the others
//   config.ts - the pauses between two attempts
// ===================

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  KEY_UPKEEP_INTERVAL,
  LOSSES_IN_A_ROW,
  WS_MAX_RECONNECT_DELAY,
  WS_RECONNECT_DELAY,
} from '../config'
import {
  $toasts,
  $upToDate,
  $userId,
  clearRooms,
  lowerUnreadCount,
  setActiveRoom,
  setCurrentUser,
  setRooms,
  showToast,
} from '../stores'
import type { ErrorMessageWS, Room } from '../types'
import type { wsManager } from '../websocket/websocket-manager'
import { recoverFrom, startChat, stopChat } from './chat.service'
import type { TabNews } from './tabs'

type Events = Parameters<typeof wsManager.start>[0]

interface Steps {
  done: string[]
  broken: Set<string>
  listed: Room[]
  events: Events | null
  identityChanged: (peerId: string) => void
  listeningAs: string | null
  hearFromOtherTab: (news: TabNews) => void
}

const steps = vi.hoisted(
  (): Steps => ({
    done: [],
    broken: new Set(),
    listed: [],
    events: null,
    identityChanged: () => undefined,
    listeningAs: null,
    hearFromOtherTab: () => undefined,
  })
)

const step = vi.hoisted(
  () =>
    (name: string) =>
    async (subject?: unknown): Promise<void> => {
      const what = typeof subject === 'string' ? `${name} ${subject}` : name
      if (steps.broken.has(name) || steps.broken.has(what)) {
        steps.done.push(`${what} failed`)
        throw new Error('offline')
      }
      steps.done.push(what)
    }
)

vi.mock('../websocket/websocket-manager', () => ({
  wsManager: {
    start: (events: Events) => {
      steps.events = events
      steps.done.push('start')
    },
    stop: () => steps.done.push('stop'),
    send: ({ status }: { status: string }) => steps.done.push(status),
  },
}))

vi.mock('../websocket/message-handlers', () => ({
  handleWSMessage: step('handle'),
}))

vi.mock('../crypto', () => ({
  cryptoService: {
    initialize: step('keys'),
    maintainKeys: step('upkeep'),
    forgetOldPreKeys: step('forget old prekeys'),
    onIdentityChange: (listener: (peerId: string) => void) => {
      steps.identityChanged = listener
    },
  },
}))

vi.mock('./room.service', () => ({
  loadRooms: async () => {
    await step('rooms')()
    return steps.listed
  },
}))

vi.mock('./session.service', () => ({ resumeSession: async () => null }))

vi.mock('./message.service', () => ({
  loadLatestMessages: step('newest of'),
  openUnreadMessages: ({ id }: Room) => step('unread of')(id),
  markRoomRead: step('read'),
  markAsNotSent: step('not sent'),
  followOtherTab: ({ type, room_id }: TabNews) => step(type)(room_id),
}))

vi.mock('./tabs', () => ({
  listenToOtherTabs: (userId: string, onNews: (news: TabNews) => void) => {
    steps.listeningAs = userId
    steps.hearFromOtherTab = onNews
  },
  stopListening: () => {
    steps.listeningAs = null
  },
}))

const COULD_NOT: ErrorMessageWS = {
  type: 'error',
  error_code: 'processing_error',
  error_message: 'A database is away',
  details: null,
}

const LOADED_IN_ORDER = [
  'online',
  'keys',
  'rooms',
  'unread of open',
  'newest of open',
  'unread of waiting',
  'forget old prekeys',
]

const page = Object.assign(new EventTarget(), { visibilityState: 'visible' })
const browserWindow = new EventTarget()

function look(visibilityState: 'visible' | 'hidden'): void {
  page.visibilityState = visibilityState
  page.dispatchEvent(new Event('visibilitychange'))
}

function leavePage(): void {
  browserWindow.dispatchEvent(new Event('pagehide'))
}

function showPage({ persisted }: { persisted: boolean }): void {
  const shown = Object.assign(new Event('pageshow'), { persisted })
  browserWindow.dispatchEvent(shown)
}

function room(id: string, unread_count: number): Room {
  return {
    id,
    unread_count,
    participants: [
      { user_id: `peer in ${id}`, username: 'bob', display_name: 'Bob' },
    ],
    updated_at: '2026-01-01T00:00:00Z',
  } as never
}

function server(): Events {
  if (steps.events === null) throw new Error('The chat was not started')
  return steps.events
}

async function settle(): Promise<void> {
  await vi.advanceTimersByTimeAsync(0)
}

async function connect(): Promise<void> {
  server().onConnected()
  await settle()
}

async function nextAttempt(): Promise<number> {
  const start = Date.now()
  steps.done = []
  while (steps.done.length === 0) await vi.advanceTimersToNextTimerAsync()
  return Date.now() - start
}

function toasts(): string[] {
  return $toasts.get().map(({ title }) => title)
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('window', browserWindow)
  vi.stubGlobal('document', page)
  page.visibilityState = 'visible'
  setCurrentUser({ id: 'alice', username: 'alice' } as never)
  steps.listed = [room('quiet', 0), room('waiting', 2), room('open', 1)]
  setRooms(steps.listed)
  setActiveRoom('open')
  startChat()
  steps.done = []
  steps.broken.clear()
})

afterEach(() => {
  stopChat()
  clearRooms()
  $toasts.set([])
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('with every connection', () => {
  it('the chat catches up, the open conversation first', async () => {
    await connect()
    expect(steps.done).toEqual(LOADED_IN_ORDER)

    steps.done = []
    await connect()
    expect(steps.done).toEqual(LOADED_IN_ORDER)
  })

  it('nothing that was loaded before is up to date any more', async () => {
    const before = $upToDate.get()
    before.roomIds.add('open')
    before.behind.add('other')
    expect(before.hasList).toBe(true)
    steps.broken.add('rooms')

    await connect()

    expect($upToDate.get()).toEqual({
      hasList: false,
      roomIds: new Set(),
      behind: new Set(),
    })
  })

  it('everything is opened that the server counts, also in a chat without a badge', async () => {
    for (const { id, updated_at } of steps.listed) {
      lowerUnreadCount(id, updated_at, 0)
    }

    await connect()

    expect(steps.done).toEqual(LOADED_IN_ORDER)
  })

  it.each(['keys', 'rooms', 'newest of', 'unread of waiting'])(
    'old prekeys stay if it could not load the %s',
    async (what) => {
      steps.broken.add(what)

      await connect()

      expect(steps.done).not.toContain('forget old prekeys')
    }
  )

  it('old prekeys stay if somebody else signed in meanwhile', async () => {
    server().onConnected()
    setCurrentUser({ id: 'carol', username: 'carol' } as never)
    await settle()

    expect(steps.done).not.toContain('forget old prekeys')
  })
})

describe('what fails', () => {
  it('is tried again after a growing pause, until it works', async () => {
    steps.broken.add('rooms')
    await connect()
    expect(toasts()).toEqual(['COULD NOT LOAD YOUR CHATS'])
    $toasts.set([])

    for (const pause of [1, 2, 4, 8, 16, 32, 64]) {
      expect(await nextAttempt()).toBe(
        Math.min(pause * WS_RECONNECT_DELAY, WS_MAX_RECONNECT_DELAY)
      )
    }
    expect(toasts()).toEqual([])

    steps.broken.clear()
    steps.done = []
    await vi.advanceTimersByTimeAsync(WS_MAX_RECONNECT_DELAY)
    expect(steps.done).toEqual(LOADED_IN_ORDER)
    await vi.advanceTimersByTimeAsync(10 * WS_MAX_RECONNECT_DELAY)
    expect(steps.done).toEqual(LOADED_IN_ORDER)
  })

  it('is said again in a second outage, which starts with the short pause', async () => {
    steps.broken.add('rooms')
    await connect()
    await nextAttempt()
    steps.broken.clear()
    await nextAttempt()
    $toasts.set([])

    steps.broken.add('rooms')
    await connect()

    expect(toasts()).toEqual(['COULD NOT LOAD YOUR CHATS'])
    expect(await nextAttempt()).toBe(WS_RECONNECT_DELAY)
  })

  describe('when somebody opens a chat during an outage', () => {
    const openChat = () => recoverFrom('COULD NOT LOAD MESSAGES')('offline')

    beforeEach(async () => {
      steps.broken.add('rooms')
      await connect()
      await nextAttempt()
      $toasts.set([])
    })

    it('is said every time', () => {
      openChat()
      expect(toasts()).toEqual(['COULD NOT LOAD MESSAGES'])
      $toasts.set([])

      openChat()
      expect(toasts()).toEqual(['COULD NOT LOAD MESSAGES'])
    })

    it('neither puts off the next attempt nor adds another one', async () => {
      await vi.advanceTimersByTimeAsync(WS_RECONNECT_DELAY)
      openChat()
      openChat()
      steps.broken.clear()

      expect(await nextAttempt()).toBe(WS_RECONNECT_DELAY)
      await vi.advanceTimersByTimeAsync(WS_MAX_RECONNECT_DELAY)
      expect(steps.done).toEqual(LOADED_IN_ORDER)
    })
  })

  it('is tried again after coming back to the chat', async () => {
    steps.broken.add('rooms')
    await connect()
    stopChat()
    startChat()

    await connect()

    expect(await nextAttempt()).toBe(WS_RECONNECT_DELAY)
  })

  it('is not tried again once the chat was left', async () => {
    steps.broken.add('rooms')
    server().onConnected()
    stopChat()
    steps.done = []

    await vi.advanceTimersByTimeAsync(WS_MAX_RECONNECT_DELAY)

    expect(steps.done).toEqual(['rooms failed'])
    expect(toasts()).toEqual([])
  })

  it('is not tried again if the chat is left before the next attempt', async () => {
    steps.broken.add('rooms')
    await connect()
    stopChat()
    steps.done = []

    await vi.advanceTimersByTimeAsync(WS_MAX_RECONNECT_DELAY)

    expect(steps.done).toEqual([])
  })

  it('makes up for a message that could not be handled', async () => {
    steps.broken.add('handle')

    server().onMessage({ type: 'heartbeat' })
    await settle()
    expect(toasts()).toEqual(['COULD NOT HANDLE A MESSAGE'])

    await vi.advanceTimersByTimeAsync(WS_RECONNECT_DELAY)
    expect(steps.done).toEqual(['handle failed', ...LOADED_IN_ORDER])
  })
})

describe('what the server says it could not do', () => {
  const complain = (details: ErrorMessageWS['details'] = null) =>
    server().onMessage({ ...COULD_NOT, details })

  it('is made up for after the short pause if it could be anything', async () => {
    complain()
    complain()

    expect(await nextAttempt()).toBe(WS_RECONNECT_DELAY)
    expect(steps.done).toEqual(LOADED_IN_ORDER)
    await vi.advanceTimersByTimeAsync(WS_MAX_RECONNECT_DELAY)
    expect(steps.done).toEqual(LOADED_IN_ORDER)
    expect(toasts()).toEqual([])
  })

  it.each<[string, Partial<ErrorMessageWS>]>([
    ['it was about a message', { details: { temp_id: 'temp-1' } }],
    ['it was refused for good', { error_code: 'not_a_member' }],
  ])('needs nothing more if %s', async (_why, difference) => {
    server().onMessage({ ...COULD_NOT, ...difference })

    await vi.advanceTimersByTimeAsync(WS_MAX_RECONNECT_DELAY)

    expect(steps.done).toEqual(['handle'])
  })

  it('is said once, and again only after it has stopped for a while', async () => {
    const isSaid = () => {
      steps.done = []
      complain()
      return steps.done.includes('handle')
    }
    expect(isSaid()).toBe(true)

    for (let attempt = 0; attempt < 10; attempt++) {
      expect(isSaid()).toBe(false)
      await nextAttempt()
      expect(isSaid()).toBe(false)
    }

    await vi.advanceTimersByTimeAsync(LOSSES_IN_A_ROW)
    expect(isSaid()).toBe(true)
  })

  it('is said about every message, however long it goes on', () => {
    for (const temp_id of ['temp-1', 'temp-2']) {
      complain()
      steps.done = []
      complain({ temp_id })
      expect(steps.done).toEqual(['handle'])
    }
  })

  it('is asked for less and less often if that never helps', async () => {
    for (const pause of [1, 2, 4, 8, 16, 32, 64]) {
      complain()
      complain()

      expect(await nextAttempt()).toBe(
        Math.min(pause * WS_RECONNECT_DELAY, WS_MAX_RECONNECT_DELAY)
      )
    }

    await vi.advanceTimersByTimeAsync(LOSSES_IN_A_ROW)
    complain()
    expect(await nextAttempt()).toBe(WS_RECONNECT_DELAY)
  })
})

describe('the connection', () => {
  it('passes on what arrives', async () => {
    server().onMessage({ type: 'heartbeat' })
    await settle()

    expect(steps.done).toEqual(['handle'])
  })

  it('has a message marked that it will not send any more', async () => {
    server().onNotSent('temp-1')
    await settle()

    expect(steps.done).toEqual(['not sent temp-1'])
  })

  it('signs out when the session has ended', () => {
    server().onSessionEnded()

    expect($userId.get()).toBeNull()
  })
})

describe('the other tabs of the account', () => {
  it('are heard for as long as the chat is open', async () => {
    expect(steps.listeningAs).toBe('alice')

    steps.hearFromOtherTab({ type: 'changed', room_id: 'open' })
    await settle()
    expect(steps.done).toEqual(['changed open'])

    stopChat()
    expect(steps.listeningAs).toBeNull()
  })

  it('are caught up with if what they did cannot be loaded', async () => {
    steps.broken.add('changed')

    steps.hearFromOtherTab({ type: 'changed', room_id: 'new' })
    await settle()
    expect(toasts()).toEqual(['COULD NOT LOAD YOUR CHATS'])

    await vi.advanceTimersByTimeAsync(WS_RECONNECT_DELAY)
    expect(steps.done).toContain('rooms')
  })
})

describe('a page that is left for another one', () => {
  it('gives its connection up, because the browser may keep the page', () => {
    leavePage()

    expect(steps.done).toEqual(['stop'])
  })

  it('connects again when the browser brings it back', async () => {
    leavePage()
    steps.done = []

    showPage({ persisted: true })
    await connect()

    expect(steps.done).toEqual(['start', ...LOADED_IN_ORDER])
  })

  it('does not connect a second time when it is shown for the first time', () => {
    showPage({ persisted: false })

    expect(steps.done).toEqual([])
  })

  it('stays without a connection if the chat was left before', () => {
    stopChat()
    steps.done = []

    leavePage()
    showPage({ persisted: true })

    expect(steps.done).toEqual([])
  })
})

describe('somebody who looks away', () => {
  it('is away, and online again with the open chat read', async () => {
    look('hidden')
    look('visible')
    await settle()

    expect(steps.done).toEqual(['away', 'online', 'read open'])
  })

  it('is told if the chat could not be marked as read, and it is made up for', async () => {
    steps.broken.add('read')

    look('visible')
    await settle()
    expect(toasts()).toEqual(['COULD NOT MARK AS READ'])

    await vi.advanceTimersByTimeAsync(WS_RECONNECT_DELAY)
    expect(steps.done).toContain('newest of open')
  })

  it('is not reported any more once the chat was left', () => {
    stopChat()
    steps.done = []

    look('hidden')

    expect(steps.done).toEqual([])
  })
})

describe('keys', () => {
  it('are looked after once an hour for as long as the chat is open', async () => {
    await vi.advanceTimersByTimeAsync(2 * KEY_UPKEEP_INTERVAL)
    expect(steps.done).toEqual(['upkeep', 'upkeep'])

    stopChat()
    steps.done = []
    await vi.advanceTimersByTimeAsync(2 * KEY_UPKEEP_INTERVAL)
    expect(steps.done).toEqual([])
  })

  it('of a contact that changed bring a warning that stays', async () => {
    steps.identityChanged('peer in open')

    await vi.advanceTimersByTimeAsync(KEY_UPKEEP_INTERVAL - 1)

    expect(toasts()).toEqual(['SAFETY NUMBER CHANGED'])
    expect($toasts.get()[0].description).toContain('BOB (@BOB)')
  })

  it('of a contact that changed again bring the warning again, even if it is still there', () => {
    showToast('info', 'SOMETHING ELSE')
    steps.identityChanged('peer in open')
    const [, first] = $toasts.get()

    steps.identityChanged('peer in open')

    expect(toasts()).toEqual(['SOMETHING ELSE', 'SAFETY NUMBER CHANGED'])
    const [, again] = $toasts.get()
    expect(again).toEqual({ ...first, id: again.id })
    expect(again.id).not.toBe(first.id)
  })
})
