// ===================
// ©AngelaMos | 2026
// StaleIndicator.tsx
//
// Dot that shows whether the data of a panel is up to date
//
// It is green for a live feed, amber for a polled one, and gray when the data is
// stale. A polled feed passes stale, which follows the state of its collector. A
// live one passes staleAfterMs, and the dot checks once a second whether the last
// event is older than that.
//
// Key components:
//   StaleIndicator - Takes stale and batch, or lastTickAt and staleAfterMs
//
// Connects to:
//   Panel.tsx - renders it in the title of every panel
//   useNow.ts - tells the time once a second
// ===================

import { useNow } from '@/lib/useNow'
import styles from './StaleIndicator.module.scss'

const TICK_MS = 1_000

export interface StaleIndicatorProps {
  stale?: boolean
  lastTickAt?: number
  staleAfterMs?: number
  batch?: boolean
}

export function StaleIndicator({
  stale = true,
  lastTickAt,
  staleAfterMs,
  batch,
}: StaleIndicatorProps): React.ReactElement {
  const now = useNow(TICK_MS)
  const isStale =
    staleAfterMs === undefined
      ? stale
      : lastTickAt === undefined || now - lastTickAt > staleAfterMs

  let state: 'live' | 'batch' | 'stale' = 'live'
  if (isStale) state = 'stale'
  else if (batch) state = 'batch'
  const className = `${styles.dot} ${styles[state]}`

  const title = lastTickAt
    ? `Last update ${new Date(lastTickAt).toISOString().slice(11, 19)} UTC`
    : undefined

  return <span className={className} title={title} aria-hidden />
}

StaleIndicator.displayName = 'StaleIndicator'
