// ===================
// ©AngelaMos | 2026
// usePriceFlash.ts
//
// Hook that tells for a moment that a price has gone up or down
//
// dir is up or down for 600 milliseconds after a change, and null otherwise. key
// is another number after every change, so a panel that uses it as the React key
// starts its animation again. The first price does not count as a change.
//
// Key exports:
//   usePriceFlash - Takes the price, or null as long as there is none
//   FlashDir - Type of dir
//
// Connects to:
//   BTCPanel.tsx, ETHPanel.tsx - color the price with it
// ===================

import { useEffect, useRef, useState } from 'react'

export type FlashDir = 'up' | 'down' | null

interface FlashState {
  dir: FlashDir
  key: number
}

const FLASH_MS = 600

export function usePriceFlash(price: number | null): FlashState {
  const prevRef = useRef<number | null>(null)
  const [state, setState] = useState<FlashState>({ dir: null, key: 0 })
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    if (price === null) return

    const prev = prevRef.current
    prevRef.current = price

    if (prev === null || price === prev) return

    if (timerRef.current !== null) clearTimeout(timerRef.current)

    const dir: FlashDir = price > prev ? 'up' : 'down'
    setState((s) => ({ dir, key: s.key + 1 }))

    timerRef.current = setTimeout(() => {
      setState((s) => ({ ...s, dir: null }))
    }, FLASH_MS)
  }, [price])

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current)
    }
  }, [])

  return state
}
