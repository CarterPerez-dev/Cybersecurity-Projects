// ===================
// © AngelaMos | 2026
// use-store.ts
//
// Lets a component follow a nanostore
//
// useStore() returns a signal with the value of the store. It changes together
// with the store, until the component is gone.
//
// Connects to:
//   Chat.tsx, Home.tsx and nine components - read their stores with it
// ===================
import type { ReadableAtom } from 'nanostores'
import { type Accessor, from } from 'solid-js'

export function useStore<T>(store: ReadableAtom<T>): Accessor<T> {
  return from<T>(
    (set) => store.subscribe((value) => set(() => value)),
    store.get()
  )
}
