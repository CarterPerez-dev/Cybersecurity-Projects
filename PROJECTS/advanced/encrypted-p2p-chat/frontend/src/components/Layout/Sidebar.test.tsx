// ===================
// © AngelaMos | 2026
// Sidebar.test.tsx
//
// Tests for what the list of conversations says while it is empty
//
// The component is rendered into a page in memory and shows what the real store
// has. A test fills it the way room.service.ts does.
//
// Tests:
//   It says that there are no conversations only once it is known
//   After a session has ended, it is not known any more
//
// Connects to:
//   Sidebar.tsx - under test
//   rooms.store.ts - real, filled by the tests
// ===================
// @vitest-environment happy-dom

import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { clearRooms, setRooms } from '../../stores'
import { Sidebar } from './Sidebar'

const LOADING = 'LOADING CONVERSATIONS'
const NOTHING_THERE = 'NO CONVERSATIONS YET'

let leave: () => void = () => undefined

function text(): string {
  return document.body.textContent
}

beforeEach(() => {
  leave = render(
    () => <Sidebar onSelect={() => undefined} />,
    document.body.appendChild(document.createElement('div'))
  )
})

afterEach(() => {
  leave()
  clearRooms()
  document.body.replaceChildren()
})

describe('an empty list of conversations', () => {
  it('says that it is loading until the server has answered', () => {
    expect(text()).toContain(LOADING)
    expect(text()).not.toContain(NOTHING_THERE)

    setRooms([])

    expect(text()).not.toContain(LOADING)
    expect(text()).toContain(NOTHING_THERE)
  })

  it('starts over when the session has ended', () => {
    setRooms([])

    clearRooms()

    expect(text()).toContain(LOADING)
  })

  it('says neither once there is a conversation', () => {
    setRooms([
      { id: 'room', participants: [], updated_at: '2026-01-01T00:00:00Z' },
    ] as never)

    expect(text()).not.toContain(LOADING)
    expect(text()).not.toContain(NOTHING_THERE)
  })
})
