// ===================
// © AngelaMos | 2026
// share.between.tabs.ts
//
// Keeps a store with drafts the same in all tabs of a browser
//
// Each tab holds a copy in memory and writes all of it to localStorage after a
// change. A tab that did not read what the others write would drop their drafts
// with its next one, and bring back what a logout in another tab has cleared.
//
// Connects to:
//   program.form.store.ts, report.form.store.ts - share their drafts
// ===================

interface PersistedStore {
  persist: {
    getOptions: () => { name?: string }
    rehydrate: () => Promise<void> | void
  }
}

export function shareBetweenTabs({ persist }: PersistedStore): void {
  window.addEventListener('storage', ({ key }) => {
    if (key === persist.getOptions().name) persist.rehydrate()
  })
}
