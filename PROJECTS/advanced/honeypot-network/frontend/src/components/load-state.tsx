// ===================
// ©AngelaMos | 2026
// load-state.tsx
//
// What a page shows in place of data that has not been loaded
//
// That is LOADING, or the reason why loading failed. The caller has to pass the
// failureReason of its query and not the error. Without data, error is empty
// again while the next attempt and its retries run, and an outage would read
// LOADING for much of the time.
//
// Connects to:
//   errors.ts - ApiError has a message for each kind of failure
//   pages - show it until a query has data
// ===================

import { ApiError } from '@/core/api'
import styles from './load-state.module.scss'

interface LoadStateProps {
  error: Error | null
}

export function LoadState({ error }: LoadStateProps) {
  if (!error) {
    return <div className={styles.state}>LOADING ...</div>
  }

  return (
    <div className={`${styles.state} ${styles.failed}`} role="alert">
      {error instanceof ApiError ? error.getUserMessage() : 'Loading failed.'}
    </div>
  )
}
