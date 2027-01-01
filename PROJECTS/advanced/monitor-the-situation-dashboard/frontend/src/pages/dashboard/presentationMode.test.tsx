// ===================
// ©AngelaMos | 2026
// presentationMode.test.tsx
//
// Tests for the keys that turn the presentation mode on and off
//
// Every check also makes sure that localStorage has the same mode as the store,
// except where the browser blocks it.
//
// Tests:
//   F switches the mode, also while it is held down only once, and Escape ends it
//   Shortcuts of the browser with one of the two keys change nothing
//   F is a letter like any other while somebody types
//   Both keys work without localStorage as well
//
// Connects to:
//   presentationMode.ts - useGlobalShortcut() is under test
//   ui.ts - has the mode
//   harness.tsx - render() shows a page that listens for the keys
// ===================

import { beforeEach, expect, it, onTestFinished, vi } from 'vitest'
import { STORAGE_KEYS } from '@/config'
import { useUIStore } from '@/stores/ui'
import { render } from '@/test/harness'
import { presentationMode } from './presentationMode'

function Page(): React.ReactElement {
  presentationMode.useGlobalShortcut()
  return <input />
}

const press = (key: string, init: KeyboardEventInit = {}): void => {
  const target = document.activeElement ?? document.body
  target.dispatchEvent(
    new KeyboardEvent('keydown', { key, bubbles: true, ...init })
  )
}

const isPresenting = (): boolean => {
  const mode = useUIStore.getState().presentationMode
  const stored = localStorage.getItem(STORAGE_KEYS.PRESENTATION_MODE)
  expect(stored).toBe(mode ? '1' : null)
  return mode
}

let page: HTMLElement

beforeEach(async () => {
  vi.useFakeTimers()
  localStorage.clear()
  page = await render(<Page />)
})

it('switches with F and ends with Escape', () => {
  press('f')
  expect(isPresenting()).toBe(true)
  press('F', { shiftKey: true })
  expect(isPresenting()).toBe(false)

  press('f')
  press('Escape')
  expect(isPresenting()).toBe(false)
})

it.each([
  ['Ctrl', { ctrlKey: true }],
  ['Cmd', { metaKey: true }],
  ['Alt', { altKey: true }],
])('leaves both keys to the browser together with %s', (_, modifier) => {
  press('f', modifier)
  expect(isPresenting()).toBe(false)

  press('f')
  press('Escape', modifier)
  expect(isPresenting()).toBe(true)
})

it('switches only once while F is held down', () => {
  press('f')
  press('f', { repeat: true })
  expect(isPresenting()).toBe(true)
})

it('does not switch while somebody types', () => {
  page.querySelector('input')?.focus()
  press('f')
  expect(isPresenting()).toBe(false)
})

it('switches as well in a browser that blocks localStorage', async () => {
  const storage = vi.spyOn(window, 'localStorage', 'get')
  storage.mockImplementation(() => {
    throw new DOMException('Access is denied for this document.')
  })
  onTestFinished(() => storage.mockRestore())
  await render(<Page />)

  press('f')
  expect(useUIStore.getState().presentationMode).toBe(true)
  press('Escape')
  expect(useUIStore.getState().presentationMode).toBe(false)
})
