// ===================
// © AngelaMos | 2026
// tabs.test.ts
//
// Tests for who hears what a tab tells the others
//
// Every tab loads the module again, and the channel between them is a real one.
// News arrive in the order in which they were sent, so a test waits for the last
// one and then knows that nothing else came before it.
//
// Tests:
//   The other tabs of the account hear it, and the tab itself does not
//   Neither a tab of another account nor one that stopped listening hears it
//   It does not get to the channel on which crypto-service.ts tells of new keys
//
// Connects to:
//   tabs.ts - under test
// ===================

import { afterEach, expect, it, vi } from 'vitest'
import type { TabNews } from './tabs'

const CHANGED: TabNews = { type: 'changed', room_id: 'room' }
const LAST: TabNews = {
  type: 'read',
  room_id: 'room',
  until: '2026-01-01T00:00:00Z',
}

const opened: { stopListening: () => void }[] = []

async function openTab(userId: string) {
  vi.resetModules()
  const tab = await import('./tabs')
  const heard: TabNews[] = []
  tab.listenToOtherTabs(userId, (news) => heard.push(news))
  opened.push(tab)
  return { ...tab, heard }
}

afterEach(() => {
  for (const { stopListening } of opened.splice(0)) stopListening()
})

it('reaches the other tabs of the account, and not the tab itself', async () => {
  const [tab, second, third] = [
    await openTab('alice'),
    await openTab('alice'),
    await openTab('alice'),
  ]

  tab.tellOtherTabs(CHANGED)
  second.tellOtherTabs(LAST)

  await vi.waitFor(() => {
    expect(third.heard).toEqual([CHANGED, LAST])
    expect(second.heard).toEqual([CHANGED])
    expect(tab.heard).toEqual([LAST])
  })
})

it('reaches neither another account nor a tab that has stopped listening', async () => {
  const [tab, listening, other, stopped] = [
    await openTab('alice'),
    await openTab('alice'),
    await openTab('bob'),
    await openTab('alice'),
  ]
  stopped.stopListening()

  tab.tellOtherTabs(CHANGED)
  stopped.tellOtherTabs(CHANGED)
  tab.tellOtherTabs(LAST)

  await vi.waitFor(() => expect(listening.heard).toEqual([CHANGED, LAST]))
  expect(other.heard).toEqual([])
  expect(stopped.heard).toEqual([])
})

it('is not taken for the new keys of a contact', async () => {
  const [tab, listening] = [await openTab('alice'), await openTab('alice')]
  const channelForKeys = new BroadcastChannel('chat:alice')
  const warn = vi.fn()
  channelForKeys.onmessage = warn

  tab.tellOtherTabs(CHANGED)

  await vi.waitFor(() => expect(listening.heard).toEqual([CHANGED]))
  channelForKeys.close()
  expect(warn).not.toHaveBeenCalled()
})
