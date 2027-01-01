// ===================
// ©AngelaMos | 2025
// auth.form.store.ts
//
// Store for the email addresses in the login form and the sign-up form
//
// They are kept in localStorage until the backend has accepted the form, so they
// are still there after a reload. The passwords are not in the store.
//
// Key exports:
//   useAuthFormStore - The store
//
// Connects to:
//   index.tsx - the login page and the page to register, with the two forms
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'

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
        name: 'auth-form-storage',
      }
    ),
    { name: 'AuthFormStore' }
  )
)
