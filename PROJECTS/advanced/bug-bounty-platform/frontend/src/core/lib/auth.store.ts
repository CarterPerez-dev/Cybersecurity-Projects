// ===================
// © AngelaMos | 2025
// auth.store.ts
//
// Store for the signed-in user and the access token
//
// The user is kept in localStorage, the token only in memory, so the API client
// has to get another one after a reload. When a session expires the user stays,
// because the next login has to know whose draft of a program is in the form.
// Nothing calls setLoading, so isLoading is always false.
//
// Key exports:
//   useAuthStore - the store, with login, logout, expire and updateUser
//   useUser, useIsAdmin - the user, and whether it is an admin
//
// Connects to:
//   program.form.store.ts - the draft, cleared by a logout or by another user
//   api.config.ts - sends and replaces the token, and calls expire
//   useAuth.ts, useUsers.ts - log in and out, and update the user
//   protected-route.tsx, shell.tsx, comments.tsx - ask who is signed in
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import { type UserResponse, UserRole } from '@/api/types'
import { STORAGE_KEYS } from '@/config'
import { useProgramFormStore } from './program.form.store'

interface AuthState {
  user: UserResponse | null
  accessToken: string | null
  isAuthenticated: boolean
  isLoading: boolean
}

interface AuthActions {
  login: (user: UserResponse, accessToken: string) => void
  logout: () => void
  expire: () => void
  setLoading: (loading: boolean) => void
  setAccessToken: (token: string | null) => void
  updateUser: (updates: Partial<UserResponse>) => void
}

type AuthStore = AuthState & AuthActions

export const useAuthStore = create<AuthStore>()(
  devtools(
    persist(
      (set, get) => ({
        user: null,
        accessToken: null,
        isAuthenticated: false,
        isLoading: false,

        login: (user, accessToken) => {
          if (get().user?.id !== user.id) {
            useProgramFormStore.getState().clearForm()
          }
          set(
            {
              user,
              accessToken,
              isAuthenticated: true,
              isLoading: false,
            },
            false,
            'auth/login'
          )
        },

        logout: () => {
          useProgramFormStore.getState().clearForm()
          set(
            {
              user: null,
              accessToken: null,
              isAuthenticated: false,
              isLoading: false,
            },
            false,
            'auth/logout'
          )
        },

        expire: () =>
          set(
            {
              accessToken: null,
              isAuthenticated: false,
              isLoading: false,
            },
            false,
            'auth/expire'
          ),

        setLoading: (loading) =>
          set({ isLoading: loading }, false, 'auth/setLoading'),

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
export const useIsAuthenticated = (): boolean =>
  useAuthStore((s) => s.isAuthenticated)
export const useIsAuthLoading = (): boolean => useAuthStore((s) => s.isLoading)
export const useAccessToken = (): string | null =>
  useAuthStore((s) => s.accessToken)

export const useHasRole = (role: UserRole): boolean => {
  const user = useAuthStore((s) => s.user)
  return user !== null && user.role === role
}

export const useIsAdmin = (): boolean => {
  const user = useAuthStore((s) => s.user)
  return user !== null && user.role === UserRole.ADMIN
}

export { UserRole }
