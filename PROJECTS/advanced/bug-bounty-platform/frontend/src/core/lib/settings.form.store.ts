// ===================
// ©AngelaMos | 2026
// settings.form.store.ts
//
// Store for the name on the settings page, not used by any file
//
// The settings page keeps the name in state of its own. Whoever uses this store
// has to clear it on logout as well, or the next account on the same browser
// sees the name.
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'

interface SettingsFormState {
  fullName: string
  setFullName: (fullName: string) => void
  clearForm: () => void
}

const initialState = {
  fullName: '',
}

export const useSettingsFormStore = create<SettingsFormState>()(
  devtools(
    persist(
      (set) => ({
        ...initialState,

        setFullName: (fullName) =>
          set({ fullName }, false, 'settingsForm/setFullName'),

        clearForm: () => set(initialState, false, 'settingsForm/clearForm'),
      }),
      {
        name: 'settings-form-storage',
      }
    ),
    { name: 'SettingsFormStore' }
  )
)
