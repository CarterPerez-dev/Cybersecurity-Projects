// ©AngelaMos | 2026
// StaleIndicator.tsx

import { useNow } from '@/lib/useNow'
import styles from './StaleIndicator.module.scss'

const TICK_MS = 1_000

export interface StaleIndicatorProps {
  stale?: boolean
  lastTickAt?: number
  staleAfterMs?: number
  batch?: boolean
}

// A polled feed passes stale, which the server decides. A live one passes
// staleAfterMs instead. When its events stop nothing renders the panel again,
// so the age is checked here once a second.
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
