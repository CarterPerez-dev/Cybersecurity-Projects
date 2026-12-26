// ©AngelaMos | 2026
// load-state.tsx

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
