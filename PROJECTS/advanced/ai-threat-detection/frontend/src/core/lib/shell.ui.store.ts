// ===================
// © AngelaMos | 2026
// shell.ui.store.ts
//
// Zustand UI state store with localStorage persistence
// and devtools integration
//
// Manages sidebarOpen (mobile drawer toggle) and
// sidebarCollapsed (desktop narrow mode) state. Persists
// sidebarCollapsed to localStorage under STORAGE_KEYS.UI via
// the persist middleware with partialize. Exposes
// toggleSidebar and toggleSidebarCollapsed actions with
// devtools action labels
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import { STORAGE_KEYS } from '@/config'

interface UIState {
  sidebarOpen: boolean
  sidebarCollapsed: boolean
  toggleSidebar: () => void
  toggleSidebarCollapsed: () => void
}

export const useUIStore = create<UIState>()(
  devtools(
    persist(
      (set) => ({
        sidebarOpen: false,
        sidebarCollapsed: false,

        toggleSidebar: () =>
          set(
            (state) => ({ sidebarOpen: !state.sidebarOpen }),
            false,
            'ui/toggleSidebar'
          ),

        toggleSidebarCollapsed: () =>
          set(
            (state) => ({ sidebarCollapsed: !state.sidebarCollapsed }),
            false,
            'ui/toggleSidebarCollapsed'
          ),
      }),
      {
        name: STORAGE_KEYS.UI,
        partialize: (state) => ({
          sidebarCollapsed: state.sidebarCollapsed,
        }),
      }
    ),
    { name: 'UIStore' }
  )
)
