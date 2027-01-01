// ===================
// ©AngelaMos | 2026
// heartbeat.ts
//
// Store with the time of the last heartbeat, or null before the first one
//
// Connects to:
//   lifecycle.ts - calls beat() for each heartbeat of the backend
//   Globe.tsx - shows LIVE or NO SIGNAL, depending on its age
//   StatusFooter.tsx - shows it as WS in the line with all feeds
// ===================

import { create } from 'zustand'

interface HeartbeatStore {
  lastTs: number | null
  beat: () => void
}

export const useHeartbeat = create<HeartbeatStore>((set) => ({
  lastTs: null,
  beat: () => set({ lastTs: Date.now() }),
}))
