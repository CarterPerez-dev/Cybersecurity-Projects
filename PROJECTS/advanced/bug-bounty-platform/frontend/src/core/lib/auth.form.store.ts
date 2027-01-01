// ===================
// ©AngelaMos | 2025
// auth.form.store.ts
//
// Store for the email address that is typed into login and sign-up
//
// Each form has its own address. It is kept in localStorage, so a reload does
// not lose it, and cleared once the server has accepted the form. The passwords
// stay in the two pages and are stored nowhere.
//
// Connects to:
//   login/index.tsx, register/index.tsx - show, change and clear the address
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import { STORAGE_KEYS } from '@/config'

interface AuthFormState {
  loginEmail: string
  registerEmail: string
  setLoginEmail: (email: string) => void
  setRegisterEmail: (email: string) => void
  clearLoginForm: () => void
  clearRegisterForm: () => void
}

export const useAuthFormStore = create<AuthFormState>()(
  devtools(
    persist(
      (set) => ({
        loginEmail: '',
        registerEmail: '',

        setLoginEmail: (email) =>
          set({ loginEmail: email }, false, 'authForm/setLoginEmail'),

        setRegisterEmail: (email) =>
          set({ registerEmail: email }, false, 'authForm/setRegisterEmail'),

        clearLoginForm: () =>
          set({ loginEmail: '' }, false, 'authForm/clearLoginForm'),

        clearRegisterForm: () =>
          set({ registerEmail: '' }, false, 'authForm/clearRegisterForm'),
      }),
      {
        name: STORAGE_KEYS.AUTH_FORM,
      }
    ),
    { name: 'AuthFormStore' }
  )
)
