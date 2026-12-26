// ©AngelaMos | 2026
// ui.ts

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
