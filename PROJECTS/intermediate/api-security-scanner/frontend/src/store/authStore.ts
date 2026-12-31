// ===========================
// ©AngelaMos | 2025
// authStore.ts
//
// Store for the login: the user, the token, and whether they are known yet
//
// localStorage has a copy, so a login survives a reload. isLoading stays true
// until loadUserFromStorage() has looked there. An expired token is not noticed
// before the first request. Login and logout also empty the query cache and the
// scan form, because the next user may be somebody else.
//
// Key exports:
//   useAuthStore - setAuth(), clearAuth(), loadUserFromStorage(), setLoading()
//
// Connects to:
//   useAuth.ts, App.tsx - set and clear the login, and restore it at the start
//   ProtectedRoute.tsx, DashboardPage.tsx, useScan.ts - read it
//   api.ts - sends the stored token, and removes the stored login after a 401
//   queryClient.ts, uiStore.ts - have what is emptied
// ===========================

import { create } from 'zustand'
import { immer } from 'zustand/middleware/immer'
import { STORAGE_KEYS } from '@/config/constants'
import { queryClient } from '@/lib/queryClient'
import { useUIStore } from '@/store/uiStore'
import type { AuthUser } from '@/types/auth.types'

interface AuthState {
  user: AuthUser | null
  token: string | null
  isAuthenticated: boolean
  isLoading: boolean
}

interface AuthActions {
  setAuth: (user: AuthUser, token: string) => void
  clearAuth: () => void
  loadUserFromStorage: () => void
  setLoading: (loading: boolean) => void
}

type AuthStore = AuthState & AuthActions

const forgetPreviousUser = (): void => {
  queryClient.clear()
  useUIStore.getState().clearScanForm()
}

export const useAuthStore = create<AuthStore>()(
  immer((set) => ({
    user: null,
    token: null,
    isAuthenticated: false,
    isLoading: true,

    setAuth: (user: AuthUser, token: string): void => {
      set((state) => {
        state.user = user
        state.token = token
        state.isAuthenticated = true
        state.isLoading = false
      })

      localStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, token)
      localStorage.setItem(STORAGE_KEYS.USER, JSON.stringify(user))
      forgetPreviousUser()
    },

    clearAuth: (): void => {
      set((state) => {
        state.user = null
        state.token = null
        state.isAuthenticated = false
        state.isLoading = false
      })

      localStorage.removeItem(STORAGE_KEYS.AUTH_TOKEN)
      localStorage.removeItem(STORAGE_KEYS.USER)
      forgetPreviousUser()
    },

    loadUserFromStorage: (): void => {
      const token = localStorage.getItem(STORAGE_KEYS.AUTH_TOKEN)
      const userJson = localStorage.getItem(STORAGE_KEYS.USER)

      if (
        token !== null &&
        token !== undefined &&
        userJson !== null &&
        userJson !== undefined
      ) {
        try {
          const user = JSON.parse(userJson) as AuthUser

          set((state) => {
            state.user = user
            state.token = token
            state.isAuthenticated = true
            state.isLoading = false
          })
        } catch {
          set((state) => {
            state.isLoading = false
          })
        }
      } else {
        set((state) => {
          state.isLoading = false
        })
      }
    },

    setLoading: (loading: boolean): void => {
      set((state) => {
        state.isLoading = loading
      })
    },
  }))
)
