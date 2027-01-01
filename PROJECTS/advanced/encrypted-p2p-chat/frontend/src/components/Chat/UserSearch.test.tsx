// ===================
// © AngelaMos | 2026
// UserSearch.test.tsx
//
// Tests for what the search for people offers
//
// The component is rendered into a page in memory. A test decides when the
// server answers which query, so an early question can get a late answer.
//
// Tests:
//   The matches can be picked, and if there are none, the list says so
//   Only the answer to what the field says now counts, whenever it comes
//   The server is asked once somebody pauses, and not for a single character
//
// Connects to:
//   UserSearch.tsx - under test
//   api-client.ts - replaced
//   config.ts - the pause before it asks
// ===================
// @vitest-environment happy-dom

import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { USER_SEARCH_DELAY } from '../../config'
import type { User } from '../../types'
import { UserSearch } from './UserSearch'

interface Question {
  query: string
  answer: (...usernames: string[]) => Promise<void>
  fail: (reason: string) => Promise<void>
}

const asked = vi.hoisted((): Question[] => [])

vi.mock('../../lib/api-client', () => ({
  api: {
    users: {
      search: ({ query }: { query: string }) =>
        new Promise((resolve, reject) => {
          asked.push({
            query,
            answer: async (...usernames) => {
              resolve({ users: usernames.map(user) })
              await vi.advanceTimersByTimeAsync(0)
            },
            fail: async (reason) => {
              reject(new Error(reason))
              await vi.advanceTimersByTimeAsync(0)
            },
          })
        }),
    },
  },
}))

function user(username: string): User {
  return {
    id: `id of ${username}`,
    username,
    display_name: username,
    is_active: true,
    created_at: '2026-01-01T00:00:00Z',
  }
}

const picked = vi.fn()
let close: () => void

function field(): HTMLInputElement {
  const input = document.querySelector('input')
  if (input === null) throw new Error('There is no field')
  return input
}

function type(text: string): void {
  field().value = text
  field().dispatchEvent(new Event('input', { bubbles: true }))
}

function search(text: string): Question {
  type(text)
  vi.advanceTimersByTime(USER_SEARCH_DELAY)
  const question = asked.at(-1)
  if (question?.query !== text) throw new Error(`Did not ask for ${text}`)
  return question
}

function offered(): string[] {
  return [...document.querySelectorAll('button')].map(
    ({ textContent }) => `@${textContent.split('@')[1]}`
  )
}

function text(): string {
  return document.body.textContent
}

beforeEach(() => {
  vi.useFakeTimers()
  asked.length = 0
  picked.mockClear()
  close = render(
    () => <UserSearch onSelect={picked} excludeIds={['id of me']} />,
    document.body.appendChild(document.createElement('div'))
  )
  field().focus()
})

afterEach(() => {
  close()
  document.body.replaceChildren()
  vi.useRealTimers()
})

describe('the matches', () => {
  it('are offered, and the one that is clicked is picked', async () => {
    await search('ali').answer('alice', 'alina')
    expect(offered()).toEqual(['@alice', '@alina'])

    document.querySelectorAll('button')[1].click()

    expect(picked.mock.calls).toEqual([[user('alina')]])
    expect(field().value).toBe('')
    expect(offered()).toEqual([])
  })

  it.each([
    ['nobody fits', []],
    ['only somebody fits who is left out', ['me']],
  ])('are not missing without a word when %s', async (_why, usernames) => {
    const question = search('nobody')
    expect(text()).not.toContain('NO USERS FOUND')

    await question.answer(...usernames)

    expect(offered()).toEqual([])
    expect(text()).toContain('NO USERS FOUND')
  })

  it('are replaced by the reason when the search failed', async () => {
    await search('ali').fail('Rate limit exceeded')

    expect(text()).toContain('RATE LIMIT EXCEEDED')
    expect(text()).not.toContain('NO USERS FOUND')
  })
})

describe('what the field says now', () => {
  it('decides, even if the answer to an earlier query comes last', async () => {
    const early = search('alice')
    await search('bob').answer('bob')

    await early.answer('alice')

    expect(offered()).toEqual(['@bob'])
  })

  it('is not disturbed by the failure of an earlier query', async () => {
    const early = search('alice')
    await search('bob').answer('bob')

    await early.fail('Rate limit exceeded')

    expect(offered()).toEqual(['@bob'])
    expect(text()).not.toContain('RATE LIMIT EXCEEDED')
  })

  it('takes back what was offered before', async () => {
    await search('alice').answer('alice')

    type('bob')

    expect(offered()).toEqual([])
  })

  it('counts in any spelling that asks the same', async () => {
    const question = search('bob')
    type('bob ')

    await question.answer('bob')

    expect(offered()).toEqual(['@bob'])
  })

  it('ends the search when it is emptied', async () => {
    const question = search('alice')
    type('')

    await question.answer('alice')

    expect(offered()).toEqual([])
    expect(text()).not.toContain('NO USERS FOUND')
  })
})

describe('the server', () => {
  it('is asked once somebody pauses, and not for a single character', () => {
    for (const typed of ['b', 'bo', 'bob']) {
      type(typed)
      vi.advanceTimersByTime(USER_SEARCH_DELAY - 1)
    }
    expect(asked).toEqual([])
    vi.advanceTimersByTime(1)
    type('b')
    vi.advanceTimersByTime(USER_SEARCH_DELAY)

    expect(asked.map(({ query }) => query)).toEqual(['bob'])
  })
})
