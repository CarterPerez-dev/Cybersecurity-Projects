// ===================
// ©AngelaMos | 2026
// stream.store.ts
//
// Zustand store for the state of the live connections
//
// Tracks whether the log and alert streams are connected, so the header and
// the log viewer can say when what they show may be behind. The events
// themselves are not kept here: they refresh the React Query caches, which
// stay the only copy of the data. Not persisted.
//
// Key exports:
//   useStreamStore - Zustand store hook with both connection flags
//
// Connects to:
//   useEventStream.ts - calls setLogConnected and setAlertConnected
//   shell.tsx, logs/index.tsx - show the connection state
// ===================

import { create } from 'zustand'
import { devtools } from 'zustand/middleware'

interface StreamState {
  logConnected: boolean
  alertConnected: boolean
  setLogConnected: (connected: boolean) => void
  setAlertConnected: (connected: boolean) => void
}

export const useStreamStore = create<StreamState>()(
  devtools(
    (set) => ({
      logConnected: false,
      alertConnected: false,

      setLogConnected: (connected) =>
        set({ logConnected: connected }, false, 'stream/logConnected'),

      setAlertConnected: (connected) =>
        set({ alertConnected: connected }, false, 'stream/alertConnected'),
    }),
    { name: 'StreamStore' }
  )
)
