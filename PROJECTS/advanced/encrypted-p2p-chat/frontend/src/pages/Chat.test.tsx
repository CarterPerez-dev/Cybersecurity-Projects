// ===================
// © AngelaMos | 2026
// Chat.test.tsx
//
// Tests for what the chat page does with what somebody does on it
//
// The page is rendered into a page in memory with everything in it, for Alice,
// who is signed in. The connection and the functions that load and send messages
// are replaced. The search is a button that picks Bob.
//
// Tests:
//   The connection lasts for as long as the page is open and somebody signed in
//   Opening a chat and scrolling up load messages, and say so if that fails, with
//     the reason that the server gives
//   No chat waits for the older messages of another one
//   Text is sent to the open chat, and comes back into the field if it is not kept
//   A failed message can be sent again and discarded by its buttons. The line above
//     the field counts them, and its button sends all of them again
//   What only fails because somebody signs out is not reported
//   A chat that was started is opened
//   Toasts stand above the field, but only while somebody can write in it
//
// Connects to:
//   Chat.tsx - under test, with the components and dialogs that it shows
//   Toast.tsx - under test as well, next to the page as in index.tsx
//   chat.service.ts - real, and so are the stores
//   message.service.ts, room.service.ts, websocket-manager.ts - replaced
// ===================
// @vitest-environment happy-dom

import { createMemoryHistory, MemoryRouter, Route } from '@solidjs/router'
import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ToastContainer } from '../components/UI'
import { stopChat } from '../services/chat.service'
import {
  discardMessage,
  loadLatestMessages,
  loadOlderMessages,
  retryFailedMessages,
  retryMessage,
  sendMessage,
} from '../services/message.service'
import { openRoomWith } from '../services/room.service'
import {
  $activeRoomId,
  $toasts,
  addRoom,
  clearMessages,
  clearRooms,
  closeModal,
  logout,
  mergeMessages,
  openModal,
  setActiveRoom,
  setCurrentUser,
  setHasMore,
  setMessageStatus,
  showToast,
} from '../stores'
import { ApiError, type Message, type User } from '../types'
import Chat from './Chat'

const ALICE = { id: 'alice', username: 'alice', display_name: 'Alice' } as User
const BOB = { id: 'bob', username: 'bob', display_name: 'Bob' } as User

const FAILED: Message = {
  id: 'temp-1',
  room_id: 'room',
  sender_id: ALICE.id,
  sender_username: ALICE.username,
  content: 'never left',
  status: 'failed',
  created_at: '2026-01-01T00:00:00Z',
}

const connection = vi.hoisted(() => ({
  start: vi.fn(),
  stop: vi.fn(),
  send: vi.fn(),
}))

vi.mock('../websocket/websocket-manager', () => ({ wsManager: connection }))

vi.mock('../services/message.service', () => ({
  discardMessage: vi.fn(),
  forgetLoadedMessages: vi.fn(),
  loadLatestMessages: vi.fn(),
  loadOlderMessages: vi.fn(),
  retryFailedMessages: vi.fn(),
  retryMessage: vi.fn(),
  sendMessage: vi.fn(),
}))

vi.mock('../services/room.service', () => ({
  openRoomWith: vi.fn(),
  UntrustedRoomError: class extends Error {},
}))

vi.mock('../components/Chat/UserSearch', () => ({
  UserSearch: (props: { onSelect: (user: User) => void }) => (
    <button type="button" onClick={() => props.onSelect(BOB)}>
      PICK BOB
    </button>
  ),
}))

let leave: () => void
let goTo: (path: string) => void

function click(label: string): void {
  const buttons = [...document.querySelectorAll('button')]
  const button = buttons.find(({ textContent }) => textContent.trim() === label)
  if (button === undefined) throw new Error(`There is no button ${label}`)
  button.click()
}

function type(text: string): HTMLInputElement {
  const field = document.querySelector('input')
  if (field === null) throw new Error('There is no field')
  field.value = text
  field.dispatchEvent(new Event('input', { bubbles: true }))
  return field
}

function write(text: string): void {
  type(text).dispatchEvent(
    new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })
  )
}

function scrollUp(): void {
  const list = document.querySelector('main .overflow-y-auto')
  if (list === null) throw new Error('There is no list')
  for (const position of [500, 0]) {
    list.scrollTop = position
    list.dispatchEvent(new Event('scroll'))
  }
}

function aboveTheField(): string {
  const list = document.querySelector('main .overflow-y-auto')?.parentElement
  const line = list?.nextElementSibling
  return line?.querySelector('input') === null ? line.textContent : ''
}

function isToastAboveTheField(): boolean {
  const toasts = document.querySelector('[role=alert]')?.parentElement
  if (toasts == null) throw new Error('There is no toast')
  return toasts.classList.contains('bottom-48')
}

function isLoading(): boolean {
  return document.querySelector('main [aria-label=Loading]') !== null
}

async function says(...titles: string[]): Promise<void> {
  await vi.waitFor(() =>
    expect($toasts.get().map(({ title }) => title)).toEqual(titles)
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  for (const act of [
    discardMessage,
    loadLatestMessages,
    loadOlderMessages,
    retryFailedMessages,
    retryMessage,
  ]) {
    vi.mocked(act).mockResolvedValue()
  }
  vi.mocked(sendMessage).mockResolvedValue(true)
  setCurrentUser(ALICE)
  addRoom({
    id: 'room',
    participants: [],
    updated_at: FAILED.created_at,
  } as never)
  const history = createMemoryHistory()
  goTo = (path) => history.set({ value: path })
  goTo('/chat')
  leave = render(
    () => (
      <>
        <MemoryRouter history={history}>
          <Route path="/chat" component={Chat} />
          <Route path="*" component={() => 'ANOTHER PAGE'} />
        </MemoryRouter>
        <ToastContainer />
      </>
    ),
    document.body.appendChild(document.createElement('div'))
  )
})

afterEach(() => {
  leave()
  closeModal()
  clearMessages()
  clearRooms()
  logout()
  $toasts.set([])
  document.body.replaceChildren()
})

describe('the chat page', () => {
  it.each<[string, () => void]>([
    ['the page is left', () => leave()],
    ['the session ends', logout],
  ])('is connected until %s', (_what, end) => {
    expect(connection.start).toHaveBeenCalledTimes(1)
    expect(connection.stop).not.toHaveBeenCalled()

    end()

    expect(connection.stop).toHaveBeenCalledTimes(1)
    expect(connection.start).toHaveBeenCalledTimes(1)
  })

  it('opens a chat as soon as it was started', async () => {
    addRoom({ id: 'new', participants: [], updated_at: '' } as never)
    vi.mocked(openRoomWith).mockResolvedValue({ id: 'new' } as never)
    click('START NEW CHAT')
    click('PICK BOB')

    click('START CHAT')

    await vi.waitFor(() => expect($activeRoomId.get()).toBe('new'))
    expect(openRoomWith).toHaveBeenCalledWith(BOB.id)
    expect(loadLatestMessages).toHaveBeenCalledWith('new')
  })

  it('has toasts above the field only while somebody can write in it', async () => {
    showToast('info', 'HELLO')
    expect(isToastAboveTheField()).toBe(false)

    setActiveRoom('room')
    expect(isToastAboveTheField()).toBe(true)

    openModal('new-conversation')
    expect(isToastAboveTheField()).toBe(false)
    closeModal()
    expect(isToastAboveTheField()).toBe(true)

    goTo('/')
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain('ANOTHER PAGE')
    )
    expect(isToastAboveTheField()).toBe(false)
  })
})

describe('an open chat', () => {
  it('loads its newest messages', () => {
    setActiveRoom('room')

    expect(loadLatestMessages).toHaveBeenCalledWith('room')
    expect($toasts.get()).toEqual([])
  })

  it('says so if it cannot load them', async () => {
    vi.mocked(loadLatestMessages).mockRejectedValue(new Error('offline'))

    setActiveRoom('room')

    await says('COULD NOT LOAD MESSAGES')
  })

  it('loads older ones when somebody scrolls up, and shows that it does', async () => {
    vi.mocked(loadOlderMessages).mockRejectedValue(new Error('offline'))
    setHasMore('room', true)
    setActiveRoom('room')
    mergeMessages('room', [FAILED])
    expect(isLoading()).toBe(false)

    scrollUp()

    expect(loadOlderMessages).toHaveBeenCalledWith('room')
    expect(isLoading()).toBe(true)
    await says('COULD NOT LOAD OLDER MESSAGES')
    await vi.waitFor(() => expect(isLoading()).toBe(false))
  })

  it('does not wait for the older messages of another one', async () => {
    let arrive: () => void = () => undefined
    vi.mocked(loadOlderMessages).mockReturnValueOnce(
      new Promise((resolve) => {
        arrive = resolve
      })
    )
    addRoom({ id: 'other', participants: [], updated_at: '' } as never)
    for (const id of ['other', 'room']) {
      setHasMore(id, true)
      setActiveRoom(id)
      mergeMessages(id, [{ ...FAILED, room_id: id }])
      expect(isLoading()).toBe(false)

      scrollUp()
      expect(loadOlderMessages).toHaveBeenLastCalledWith(id)
    }
    await vi.waitFor(() => expect(isLoading()).toBe(false))

    setActiveRoom('other')
    expect(isLoading()).toBe(true)
    scrollUp()
    expect(loadOlderMessages).toHaveBeenCalledTimes(2)

    arrive()
    await vi.waitFor(() => expect(isLoading()).toBe(false))
  })

  it('repeats what the server says about a failure', async () => {
    const failure = new ApiError(503, null, 'A database is away')
    vi.mocked(loadLatestMessages).mockRejectedValue(failure)
    vi.mocked(sendMessage).mockRejectedValue(failure)

    setActiveRoom('room')
    write('hello')

    await vi.waitFor(() =>
      expect($toasts.get().map(({ description }) => description)).toEqual([
        'A DATABASE IS AWAY. IT WILL BE TRIED AGAIN UNTIL IT WORKS',
        'A DATABASE IS AWAY. PLEASE TRY AGAIN',
      ])
    )
  })

  it('sends what somebody writes, and says so if it cannot', async () => {
    vi.mocked(sendMessage).mockRejectedValue(new Error('disk full'))
    setActiveRoom('room')

    write('hello')

    expect(sendMessage).toHaveBeenCalledWith('room', 'hello')
    await says('SEND FAILED')
  })

  it('gives the text back if it is not kept, in front of what was typed since', async () => {
    let answer: (isKept: boolean) => void = () => undefined
    vi.mocked(sendMessage).mockReturnValueOnce(
      new Promise((resolve) => {
        answer = resolve
      })
    )
    setActiveRoom('room')

    write('hello')
    expect(document.querySelector('input')?.value).toBe('')
    type('and more')
    answer(false)

    await vi.waitFor(() =>
      expect(document.querySelector('input')?.value).toBe('hello and more')
    )
  })

  it.each([
    ['is kept', () => Promise.resolve(true)],
    ['stands in the chat as not sent', () => Promise.reject(new Error('full'))],
  ])('leaves the field empty if the text %s', async (_, answer) => {
    vi.mocked(sendMessage).mockImplementationOnce(answer)
    setActiveRoom('room')

    write('hello')
    await new Promise((resolve) => setTimeout(resolve))

    expect(document.querySelector('input')?.value).toBe('')
  })

  it.each([
    ['NOT SENT. TRY AGAIN', retryMessage, 'SEND FAILED'],
    ['DISCARD', discardMessage, 'DISCARD FAILED'],
  ])('has a button %s in a failed message', async (label, act, title) => {
    vi.mocked(act).mockRejectedValue(new Error('disk full'))
    setActiveRoom('room')
    mergeMessages('room', [FAILED])

    click(label)

    expect(act).toHaveBeenCalledWith(FAILED)
    await says(title)
  })

  it('says above the field how many messages were not sent, until there are none', () => {
    addRoom({ id: 'other', participants: [], updated_at: '' } as never)
    mergeMessages('other', [{ ...FAILED, room_id: 'other' }])
    setActiveRoom('room')
    expect(aboveTheField()).not.toContain('NOT SENT')

    const others = ['temp-2', 'temp-3'].map((id) => ({ ...FAILED, id }))
    for (const [failed, line] of [
      [[FAILED], '1 MESSAGE NOT SENT'],
      [others, '3 MESSAGES NOT SENT'],
    ] as const) {
      mergeMessages('room', [...failed])
      expect(aboveTheField()).toContain(line)
    }

    for (const { id } of [FAILED, ...others]) {
      setMessageStatus('room', id, 'sending')
    }
    expect(aboveTheField()).not.toContain('NOT SENT')
  })

  it('sends all failed messages again by the button above the field, and says so if it cannot', async () => {
    vi.mocked(retryFailedMessages).mockRejectedValue(new Error('disk full'))
    setActiveRoom('room')
    mergeMessages('room', [FAILED])

    click('TRY AGAIN')

    expect(retryFailedMessages).toHaveBeenCalledWith('room')
    await says('SEND FAILED')
  })

  it.each<[string, () => void]>([
    ['is signing out', stopChat],
    ['was signed out', logout],
  ])('says nothing about what fails because somebody %s', async (_when, end) => {
    let fail: (reason: Error) => void = () => undefined
    const press = new Promise<void>((_resolve, reject) => {
      fail = reject
    })
    vi.mocked(retryFailedMessages).mockReturnValue(press)
    setActiveRoom('room')
    mergeMessages('room', [FAILED])
    click('TRY AGAIN')

    end()
    fail(new Error('No account is open'))
    await expect(press).rejects.toThrow()

    expect($toasts.get()).toEqual([])
  })
})
