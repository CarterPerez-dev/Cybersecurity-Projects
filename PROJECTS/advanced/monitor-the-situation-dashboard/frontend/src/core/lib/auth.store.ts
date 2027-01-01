// ===================
// © AngelaMos | 2025
// auth.store.ts
//
// Store for the user who is logged in, and for the access token
//
// The user is remembered in localStorage, the access token is gone after a
// reload. The API client then gets another one with the refresh token, which is
// in a cookie that scripts cannot read. setUser() replaces the account of whoever
// is logged in, and does nothing after a logout. The logins since the page was
// loaded are counted, so a late answer can tell its own login from the next one
// of the same user.
//
// Key exports:
//   useAuthStore - The store, with login(), logout() and two more functions
//   useUser - The user, or null
//
// Connects to:
//   api.config.ts - sends the access token, replaces it or the account, logs out
//   useAuth.ts, useUsers.ts - log in and out, and update the user
//   protected-route.tsx - lets the user in or not
//   TopStrip.tsx, index.tsx (settings) - ask for the user, or if there is one
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import type { UserResponse } from '@/api/types'
import { STORAGE_KEYS } from '@/config'

interface AuthState {
  user: UserResponse | null
  accessToken: string | null
  isAuthenticated: boolean
  logins: number
}

interface AuthActions {
  login: (user: UserResponse, accessToken: string) => void
  logout: () => void
  setAccessToken: (token: string | null) => void
  setUser: (user: UserResponse) => void
}

type AuthStore = AuthState & AuthActions

export const useAuthStore = create<AuthStore>()(
  devtools(
    persist(
      (set) => ({
        user: null,
        accessToken: null,
        isAuthenticated: false,
        logins: 0,

        login: (user, accessToken) =>
          set(
            ({ logins }) => ({
              user,
              accessToken,
              isAuthenticated: true,
              logins: logins + 1,
            }),
            false,
            'auth/login'
          ),

        logout: () =>
          set(
            { user: null, accessToken: null, isAuthenticated: false },
            false,
            'auth/logout'
          ),

        setAccessToken: (token) =>
          set({ accessToken: token }, false, 'auth/setAccessToken'),

        setUser: (user) =>
          set(
            (state) => (state.isAuthenticated ? { user } : state),
            false,
            'auth/setUser'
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
