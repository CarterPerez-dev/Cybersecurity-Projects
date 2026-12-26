// ===================
// © AngelaMos | 2026
// use-store.ts
// ===================
import type { ReadableAtom } from 'nanostores'
import { type Accessor, from } from 'solid-js'

/**
 * Shows a store on the screen. A new value replaces the one before and never
 * changes it, because the code that looks up who a message goes to reads the
 * same objects
 */
export function useStore<T>(store: ReadableAtom<T>): Accessor<T> {
  return from<T>(
    (set) => store.subscribe((value) => set(() => value)),
    store.get()
  )
}
