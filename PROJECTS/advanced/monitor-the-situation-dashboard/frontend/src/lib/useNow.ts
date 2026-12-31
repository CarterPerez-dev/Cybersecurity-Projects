// ===================
// ©AngelaMos | 2026
// useNow.ts
//
// Hook that returns the current time and updates it at a fixed interval
//
// Each update renders the component again, so an age that it shows keeps growing
// when no new data arrives.
//
// Connects to:
//   StatusFooter.tsx, StaleIndicator.tsx - work out ages once a second
//   globeLayers.ts - removes the points that are too old once a minute
// ===================

import { useEffect, useState } from 'react'

export function useNow(intervalMs: number): number {
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])

  return now
}
