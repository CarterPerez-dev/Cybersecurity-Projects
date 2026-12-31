// ===================
// ©AngelaMos | 2025
// shell.ui.store.ts
//
// Store for a theme and a sidebar, which nothing uses yet
//
// The app has one look and no sidebar, and the build leaves this file out. In
// use, theme and sidebarCollapsed would survive a reload, in localStorage under
// ui-storage. STORAGE_KEYS.UI in config.ts names another key, rveng-ui, which
// this file does not read.
//
// Key exports:
//   useUIStore - the store with all its actions
//   useTheme, useSidebarOpen, useSidebarCollapsed - one value each
//
// Connects to:
//   index.ts (lib) - exports it again
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'

type Theme = 'light' | 'dark' | 'system'

interface UIState {
  theme: Theme
  sidebarOpen: boolean
  sidebarCollapsed: boolean
  setTheme: (theme: Theme) => void
  toggleSidebar: () => void
  setSidebarOpen: (open: boolean) => void
  toggleSidebarCollapsed: () => void
}

export const useUIStore = create<UIState>()(
  devtools(
    persist(
      (set) => ({
        theme: 'dark',
        sidebarOpen: false,
        sidebarCollapsed: false,

        setTheme: (theme) => set({ theme }, false, 'ui/setTheme'),

        toggleSidebar: () =>
          set(
            (state) => ({ sidebarOpen: !state.sidebarOpen }),
            false,
            'ui/toggleSidebar'
          ),

        setSidebarOpen: (open) =>
          set({ sidebarOpen: open }, false, 'ui/setSidebarOpen'),

        toggleSidebarCollapsed: () =>
          set(
            (state) => ({ sidebarCollapsed: !state.sidebarCollapsed }),
            false,
            'ui/toggleSidebarCollapsed'
          ),
      }),
      {
        name: 'ui-storage',
        partialize: (state) => ({
          theme: state.theme,
          sidebarCollapsed: state.sidebarCollapsed,
        }),
      }
    ),
    { name: 'UIStore' }
  )
)

export const useTheme = (): Theme => useUIStore((s) => s.theme)
export const useSidebarOpen = (): boolean => useUIStore((s) => s.sidebarOpen)
export const useSidebarCollapsed = (): boolean =>
  useUIStore((s) => s.sidebarCollapsed)
