// ©AngelaMos | 2026
// globeEvents.ts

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
