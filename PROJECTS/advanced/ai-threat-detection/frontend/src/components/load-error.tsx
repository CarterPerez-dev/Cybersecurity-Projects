// ===================
// © AngelaMos | 2026
// load-error.tsx
//
// Message for data that could not be loaded, with a retry
//
// Names what is missing and why, and offers to ask again.
// The query functions throw an ApiError when a request fails
// and a ZodError when the answer does not have the expected
// shape, and only the first one has a message for users.
// Pages show this in place of their content, because an empty
// dashboard of a detection system reads as an all-clear.
// Connects to core/api/errors, pages/dashboard, pages/threats,
// pages/models
// ===================

import { ApiError } from '@/core/api'
import styles from './load-error.module.scss'

interface LoadErrorProps {
  subject: string
  error: Error
  onRetry: () => void
}

export function LoadError({
  subject,
  error,
  onRetry,
}: LoadErrorProps): React.ReactElement {
  const reason =
    error instanceof ApiError
      ? error.getUserMessage()
      : 'The server sent an unexpected answer.'

  return (
    <div role="alert" className={styles.error}>
      <p className={styles.message}>
        Could not load {subject}. {reason}
      </p>
      <button type="button" className={styles.retryBtn} onClick={() => onRetry()}>
        Retry
      </button>
    </div>
  )
}
