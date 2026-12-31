// ===========================
// ©AngelaMos | 2025
// uiStore.ts
//
// Store for what was typed into the forms, and for which results are open
//
// All of it is written to localStorage and stays there when the browser is
// closed, so a password or a token must not be added. Those belong in the state
// of their form. Data of another version is dropped and not migrated, as it can
// hold passwords. Opening a form clears every form that has not changed for
// seven days.
//
// Key exports:
//   useUIStore - the fields, and the functions that set, clear and expire them
//
// Connects to:
//   LoginForm.tsx, RegisterForm.tsx - keep the email here
//   NewScanForm.tsx - keeps every field but the token for the target
//   TestResultCard.tsx - keeps whether its evidence is open
//   authStore.ts - clears the scan form at login and logout
//   constants.ts - SCAN_TEST_TYPES has the test that is selected at first
// ===========================

import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import { immer } from 'zustand/middleware/immer'
import { SCAN_TEST_TYPES, type ScanTestType } from '@/config/constants'

interface LoginFormState {
  email: string
  expiresAt: number | null
}

interface RegisterFormState {
  email: string
  expiresAt: number | null
}

interface ScanFormState {
  targetUrl: string
  selectedTests: ScanTestType[]
  maxRequests: string
  expiresAt: number | null
}

interface TestResultsState {
  expandedTests: Record<number, boolean>
}

interface UIState {
  loginForm: LoginFormState
  registerForm: RegisterFormState
  scanForm: ScanFormState
  testResults: TestResultsState
}

interface UIActions {
  setLoginFormField: (
    field: keyof Omit<LoginFormState, 'expiresAt'>,
    value: string
  ) => void
  setRegisterFormField: (
    field: keyof Omit<RegisterFormState, 'expiresAt'>,
    value: string
  ) => void
  setScanFormField: (
    field: keyof Omit<ScanFormState, 'expiresAt'>,
    value: string | ScanTestType[]
  ) => void
  toggleTestExpanded: (testId: number) => void
  clearLoginForm: () => void
  clearRegisterForm: () => void
  clearScanForm: () => void
  clearExpiredData: () => void
}

type UIStore = UIState & UIActions

const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000

const getExpiry = (): number => Date.now() + SEVEN_DAYS_MS

const initialLoginForm: LoginFormState = {
  email: '',
  expiresAt: null,
}

const initialRegisterForm: RegisterFormState = {
  email: '',
  expiresAt: null,
}

const initialScanForm: ScanFormState = {
  targetUrl: '',
  selectedTests: [SCAN_TEST_TYPES.RATE_LIMIT],
  maxRequests: '50',
  expiresAt: null,
}

const initialTestResults: TestResultsState = {
  expandedTests: {},
}

const initialState: UIState = {
  loginForm: initialLoginForm,
  registerForm: initialRegisterForm,
  scanForm: initialScanForm,
  testResults: initialTestResults,
}

export const useUIStore = create<UIStore>()(
  persist(
    immer((set) => ({
      ...initialState,

      setLoginFormField: (field, value): void => {
        set((state) => {
          state.loginForm[field] = value
          state.loginForm.expiresAt = getExpiry()
        })
      },

      setRegisterFormField: (field, value): void => {
        set((state) => {
          state.registerForm[field] = value
          state.registerForm.expiresAt = getExpiry()
        })
      },

      setScanFormField: (field, value): void => {
        set((state) => {
          state.scanForm[field] = value as never
          state.scanForm.expiresAt = getExpiry()
        })
      },

      toggleTestExpanded: (testId): void => {
        set((state) => {
          const currentValue = state.testResults.expandedTests[testId] ?? false
          state.testResults.expandedTests[testId] = !currentValue
        })
      },

      clearLoginForm: (): void => {
        set((state) => {
          state.loginForm = initialLoginForm
        })
      },

      clearRegisterForm: (): void => {
        set((state) => {
          state.registerForm = initialRegisterForm
        })
      },

      clearScanForm: (): void => {
        set((state) => {
          state.scanForm = initialScanForm
        })
      },

      clearExpiredData: (): void => {
        set((state) => {
          const now = Date.now()

          if (
            state.loginForm.expiresAt !== null &&
            state.loginForm.expiresAt < now
          ) {
            state.loginForm = initialLoginForm
          }

          if (
            state.registerForm.expiresAt !== null &&
            state.registerForm.expiresAt < now
          ) {
            state.registerForm = initialRegisterForm
          }

          if (
            state.scanForm.expiresAt !== null &&
            state.scanForm.expiresAt < now
          ) {
            state.scanForm = initialScanForm
          }
        })
      },
    })),
    {
      name: 'ui-storage',
      version: 1,
      migrate: () => initialState,
      partialize: (state) => ({
        loginForm: state.loginForm,
        registerForm: state.registerForm,
        scanForm: state.scanForm,
        testResults: state.testResults,
      }),
    }
  )
)
