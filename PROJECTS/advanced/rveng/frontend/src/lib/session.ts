// ===================
// © AngelaMos | 2026
// session.ts
//
// The id under which the API remembers what this browser has solved
//
// There is no login, so the id is all that connects somebody to their progress.
// It is random and stays in localStorage. If the browser blocks that, it only
// lasts until the next reload. crypto.randomUUID() is only there on https and
// for a server on the same machine. Elsewhere createId() makes a simpler id.
//
// Key exports:
//   getSessionId() - the id, made on the first visit
//
// Connects to:
//   index.ts (hooks) - sends it for progress, disassembly, and submissions
//   config.ts - STORAGE_KEYS.SESSION is the key in localStorage
//   store.py - keeps the solved challenges of each session
// ===================

import { STORAGE_KEYS } from '@/config'

function createId(): string {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) {
    return crypto.randomUUID()
  }
  return `s-${Math.random().toString(36).slice(2)}-${Date.now().toString(36)}`
}

let cached: string | null = null

export function getSessionId(): string {
  if (cached !== null) {
    return cached
  }
  try {
    const existing = localStorage.getItem(STORAGE_KEYS.SESSION)
    if (existing) {
      cached = existing
      return existing
    }
    const fresh = createId()
    localStorage.setItem(STORAGE_KEYS.SESSION, fresh)
    cached = fresh
    return fresh
  } catch {
    cached = createId()
    return cached
  }
}
