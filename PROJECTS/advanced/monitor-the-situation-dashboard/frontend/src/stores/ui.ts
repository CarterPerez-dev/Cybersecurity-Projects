// ===================
// ©AngelaMos | 2026
// ui.ts
//
// Store for the presentation mode, the alerts in the banner and the About dialog
//
// The alerts form a queue, and dismissAlert removes the first one. An alert with
// the ID of one that is waiting takes its place.
//
// Key exports:
//   useUIStore - The store
//   AlertState - An alert with its ID and its text
//
// Connects to:
//   lifecycle.ts - adds an alert for a KEV entry or a strong earthquake
//   AlertBanner.tsx - shows the first alert and dismisses it
//   presentationMode.ts - turns the presentation mode on and off
//   TopStrip.tsx, About.tsx - open and close the dialog
//   upsertById.ts - adds or replaces an alert
// ===================

import { create } from 'zustand'
import { upsertById } from '@/lib/upsertById'

export interface AlertState {
  id: string
  message: string
}

interface UIStore {
  presentationMode: boolean
  setPresentationMode: (on: boolean) => void
  togglePresentationMode: () => void

  alerts: AlertState[]
  showAlert: (a: AlertState) => void
  dismissAlert: () => void

  aboutOpen: boolean
  openAbout: () => void
  closeAbout: () => void
}

export const useUIStore = create<UIStore>((set) => ({
  presentationMode: false,
  setPresentationMode: (on) => set({ presentationMode: on }),
  togglePresentationMode: () =>
    set((s) => ({ presentationMode: !s.presentationMode })),

  alerts: [],
  showAlert: (a) => set(({ alerts }) => ({ alerts: upsertById(alerts, a) })),
  dismissAlert: () => set(({ alerts }) => ({ alerts: alerts.slice(1) })),

  aboutOpen: false,
  openAbout: () => set({ aboutOpen: true }),
  closeAbout: () => set({ aboutOpen: false }),
}))
