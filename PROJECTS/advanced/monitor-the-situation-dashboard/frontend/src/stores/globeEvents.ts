// ===================
// ©AngelaMos | 2026
// globeEvents.ts
//
// Store for the rings on the globe
//
// evict removes the rings whose time is over, and no more than 200 are kept.
//
// Key exports:
//   useGlobeEvents - The store, with pushRing() and evict()
//   GlobeRing - A ring with its place and its lifetime
//
// Connects to:
//   lifecycle.ts - adds a ring for each new earthquake, and calls evict()
//   globeLayers.ts - returns the rings for the globe
// ===================

import { create } from 'zustand'

export interface GlobeRing {
  id: string
  lat: number
  lng: number
  emittedAt: number
  ttlMs: number
}

interface GlobeStore {
  rings: GlobeRing[]
  pushRing: (r: GlobeRing) => void
  evict: (now: number) => void
}

const RING_CAP = 200

export const useGlobeEvents = create<GlobeStore>((set) => ({
  rings: [],
  pushRing: (r) =>
    set((s) => ({
      rings: [...s.rings, r].slice(-RING_CAP),
    })),
  evict: (now) =>
    set((s) => ({
      rings: s.rings.filter((r) => now - r.emittedAt < r.ttlMs),
    })),
}))
