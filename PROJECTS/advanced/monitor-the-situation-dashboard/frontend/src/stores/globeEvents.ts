// ===================
// ©AngelaMos | 2026
// globeEvents.ts
//
// Store for the rings on the globe, and for a place that the camera moves to
//
// evict removes the rings whose time is over, and no more than 200 are kept.
// Nothing calls focus() yet, so focusEvent is always null.
//
// Key exports:
//   useGlobeEvents - The store, with pushRing(), evict() and focus()
//   GlobeRing, GlobeLocation - A ring with its lifetime, and a place
//
// Connects to:
//   lifecycle.ts - adds a ring for each new earthquake, and calls evict()
//   globeLayers.ts - returns the rings for the globe
//   Globe.tsx - moves the camera to focusEvent
// ===================

import { create } from 'zustand'

export interface GlobeLocation {
  lat: number
  lng: number
}

export interface GlobeRing extends GlobeLocation {
  id: string
  emittedAt: number
  ttlMs: number
}

interface GlobeStore {
  rings: GlobeRing[]
  focusEvent: GlobeLocation | null
  pushRing: (r: GlobeRing) => void
  evict: (now: number) => void
  focus: (p: GlobeLocation | null) => void
}

const RING_CAP = 200

export const useGlobeEvents = create<GlobeStore>((set) => ({
  rings: [],
  focusEvent: null,
  pushRing: (r) =>
    set((s) => ({
      rings: [...s.rings, r].slice(-RING_CAP),
    })),
  evict: (now) =>
    set((s) => ({
      rings: s.rings.filter((r) => now - r.emittedAt < r.ttlMs),
    })),
  focus: (p) => set({ focusEvent: p }),
}))
