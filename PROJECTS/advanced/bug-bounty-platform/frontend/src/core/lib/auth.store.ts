// ===================
// © AngelaMos | 2025
// auth.store.ts
//
// Store for the signed-in user and the access token
//
// The user is kept in localStorage, the token only in memory, so the API client
// has to get another one after a reload. The user is a copy from the server, and the
// Shell puts a newer one in whenever it has loaded one. When a session expires the
// user stays, because the next login has to know whose drafts are in the forms.
//
// Key exports:
//   useAuthStore - the store, with login, logout, expire and updateUser
//   useUser, useIsAdmin - the user, and whether it is an admin
//
// Connects to:
//   program.form.store.ts, report.form.store.ts - drafts, cleared by a logout
//     or by another user
//   api.config.ts - sends and replaces the token, and calls expire
//   useAuth.ts, useUsers.ts - log in and out, and change the name
//   shell.tsx - updates the user with what the server has
//   protected-route.tsx, dashboard/index.tsx, comments.tsx - ask who is signed in
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import { type UserResponse, UserRole } from '@/api/types'
import { STORAGE_KEYS } from '@/config'
import { useProgramFormStore } from './program.form.store'
import { useReportFormStore } from './report.form.store'

interface AuthState {
  user: UserResponse | null
  accessToken: string | null
  isAuthenticated: boolean
}

interface AuthActions {
  login: (user: UserResponse, accessToken: string) => void
  logout: () => void
  expire: () => void
  setAccessToken: (token: string | null) => void
  updateUser: (updates: Partial<UserResponse>) => void
}

type AuthStore = AuthState & AuthActions

const clearDrafts = (): void => {
  useProgramFormStore.getState().clearForms()
  useReportFormStore.getState().clearForms()
}

export const useAuthStore = create<AuthStore>()(
  devtools(
    persist(
      (set, get) => ({
        user: null,
        accessToken: null,
        isAuthenticated: false,

        login: (user, accessToken) => {
          if (get().user?.id !== user.id) clearDrafts()
          set({ user, accessToken, isAuthenticated: true }, false, 'auth/login')
        },

        logout: () => {
          clearDrafts()
          set(
            { user: null, accessToken: null, isAuthenticated: false },
            false,
            'auth/logout'
          )
        },

        expire: () =>
          set(
            { accessToken: null, isAuthenticated: false },
            false,
            'auth/expire'
          ),

        setAccessToken: (token) =>
          set({ accessToken: token }, false, 'auth/setAccessToken'),

        updateUser: (updates) =>
          set(
            (state) => ({
              user: state.user !== null ? { ...state.user, ...updates } : null,
            }),
            false,
            'auth/updateUser'
          ),
      }),
      {
        name: STORAGE_KEYS.AUTH,
        partialize: (state) => ({
          user: state.user,
          isAuthenticated: state.isAuthenticated,
        }),
      }
    ),
    { name: 'AuthStore' }
  )
)

export const useUser = (): UserResponse | null => useAuthStore((s) => s.user)

export const useIsAdmin = (): boolean =>
  useAuthStore((s) => s.user?.role === UserRole.ADMIN)
