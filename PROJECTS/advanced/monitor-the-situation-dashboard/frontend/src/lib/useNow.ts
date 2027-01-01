// ===================
// ©AngelaMos | 2026
// useNow.ts
//
// Hook that returns the current time and renders the component again and again
//
// It does so at a fixed interval, so an age that the component shows keeps
// growing when no new data arrives. The time is that of the render, so data that
// has just arrived is never newer.
//
// Connects to:
//   StatusFooter.tsx, StaleIndicator.tsx, Globe.tsx - work out ages every second
//   BottomTicker.tsx, WikiPanel.tsx - show ages that begin with seconds
//   EarthquakePanel.tsx and four more panels - show ages from a minute on
//   globeLayers.ts - removes the points that are too old once a minute
// ===================

import { useEffect, useReducer } from 'react'

export function useNow(intervalMs: number): number {
  const [, renderAgain] = useReducer((count: number) => count + 1, 0)

  useEffect(() => {
    const id = setInterval(renderAgain, intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])

  return Date.now()
}
