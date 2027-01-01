// ===================
// ©AngelaMos | 2026
// presentationMode.ts
//
// Keys that turn the presentation mode on and off, and its place in localStorage
//
// F switches between both, except while somebody types into a text field.
// Escape turns the mode off. Together with Ctrl, Cmd or Alt, both keys belong to
// the browser, such as Ctrl+F for its search. The choice is still there on the
// next visit, unless the browser blocks localStorage.
//
// Key exports:
//   presentationMode - useGlobalShortcut() listens for the keys, readInitial()
//     reads what was stored
//
// Connects to:
//   ui.ts - presentationMode, by which the strips and the footer hide themselves
//   Dashboard.tsx - calls useGlobalShortcut()
// ===================

import { useEffect } from 'react'
import { STORAGE_KEYS } from '@/config'
import { useUIStore } from '@/stores/ui'

function storageIfAllowed(): Storage | undefined {
  try {
    return localStorage
  } catch {
    return undefined
  }
}

function readInitial(): boolean {
  return storageIfAllowed()?.getItem(STORAGE_KEYS.PRESENTATION_MODE) === '1'
}

function persist(on: boolean): void {
  if (on) {
    storageIfAllowed()?.setItem(STORAGE_KEYS.PRESENTATION_MODE, '1')
  } else {
    storageIfAllowed()?.removeItem(STORAGE_KEYS.PRESENTATION_MODE)
  }
}

function isTypingInForm(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  if (target.isContentEditable) return true
  return (
    target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement
  )
}

function belongsToBrowser(e: KeyboardEvent): boolean {
  return e.ctrlKey || e.metaKey || e.altKey
}

export const presentationMode = {
  readInitial,
  useGlobalShortcut(): void {
    const setMode = useUIStore((s) => s.setPresentationMode)

    useEffect(() => {
      setMode(readInitial())

      function onKey(e: KeyboardEvent): void {
        if (e.repeat || belongsToBrowser(e)) return
        if (e.key === 'f' || e.key === 'F') {
          if (isTypingInForm(e.target)) return
          const next = !useUIStore.getState().presentationMode
          setMode(next)
          persist(next)
        } else if (e.key === 'Escape') {
          setMode(false)
          persist(false)
        }
      }

      document.addEventListener('keydown', onKey)
      return () => document.removeEventListener('keydown', onKey)
    }, [setMode])
  },
}
