// ===================
// © AngelaMos | 2026
// NewConversation.test.tsx
//
// Tests for what the dialog says when a chat starts, or does not
//
// The dialog is rendered into a page in memory. The search is replaced by a
// button that picks Bob, and a test decides what opening the room leads to.
//
// Tests:
//   A new chat closes the dialog
//   A failure is explained and logged, and the dialog stays open
//   A chat that was refused already has a warning, and gets no second message
//
// Connects to:
//   NewConversation.tsx - under test
//   room.service.ts - replaced, except for its error
//   ui.store.ts - real, holds the toasts
// ===================
// @vitest-environment happy-dom

import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { UntrustedRoomError } from '../../services'
import { $toasts } from '../../stores'
import { ApiError, type User } from '../../types'
import { NewConversation } from './NewConversation'

const BOB: User = {
  id: 'id of bob',
  username: 'bob',
  display_name: 'Bob',
  is_active: true,
  created_at: '2026-01-01T00:00:00Z',
}

vi.mock('../../services', () => ({
  UntrustedRoomError: class extends Error {},
}))

vi.mock('./UserSearch', () => ({
  UserSearch: (props: { onSelect: (user: User) => void }) => (
    <button type="button" onClick={() => props.onSelect(BOB)}>
      PICK BOB
    </button>
  ),
}))

const openRoom = vi.fn<(userId: string) => Promise<void>>()
const close = vi.fn()
const log = vi.spyOn(console, 'warn')
let leave: () => void

function click(label: string): void {
  const buttons = [...document.querySelectorAll('button')]
  const button = buttons.find(({ textContent }) => textContent.trim() === label)
  if (button === undefined) throw new Error(`There is no button ${label}`)
  button.click()
}

async function startChatWithBob(): Promise<void> {
  click('PICK BOB')
  click('START CHAT')
  await vi.waitFor(() => expect(openRoom).toHaveBeenCalledWith(BOB.id))
}

function toasts(): (string | undefined)[][] {
  return $toasts.get().map(({ title, description }) => [title, description])
}

beforeEach(() => {
  openRoom.mockReset()
  close.mockReset()
  log.mockReset()
  $toasts.set([])
  leave = render(
    () => <NewConversation isOpen onClose={close} onCreateRoom={openRoom} />,
    document.body.appendChild(document.createElement('div'))
  )
})

afterEach(() => {
  leave()
  document.body.replaceChildren()
})

describe('starting a chat', () => {
  it('closes the dialog when it worked', async () => {
    openRoom.mockResolvedValue()

    await startChatWithBob()

    await vi.waitFor(() => expect(close).toHaveBeenCalledTimes(1))
    expect(toasts()).toEqual([['CHAT CREATED', 'STARTED CONVERSATION WITH BOB']])
  })

  it.each([
    [
      'what the server answered',
      new ApiError(404, null, 'Participant not found'),
      'PARTICIPANT NOT FOUND',
    ],
    [
      'that there was no answer',
      new TypeError('Failed to fetch'),
      'THE SERVER COULD NOT BE REACHED. PLEASE TRY AGAIN',
    ],
    [
      'to try again after any other failure',
      new Error('No account is open'),
      'PLEASE TRY AGAIN',
    ],
  ])('says %s, and leaves the dialog open', async (_what, failure, text) => {
    openRoom.mockRejectedValue(failure)

    await startChatWithBob()

    await vi.waitFor(() =>
      expect(toasts()).toEqual([['FAILED TO CREATE CHAT', text]])
    )
    expect(log).toHaveBeenCalledWith(expect.anything(), failure)
    expect(close).not.toHaveBeenCalled()
  })

  it('adds nothing to the warning of a chat that was refused', async () => {
    const refusal = new UntrustedRoomError()
    openRoom.mockRejectedValue(refusal)

    await startChatWithBob()

    await vi.waitFor(() =>
      expect(log).toHaveBeenCalledWith(expect.anything(), refusal)
    )
    expect(toasts()).toEqual([])
    expect(close).not.toHaveBeenCalled()
  })
})
