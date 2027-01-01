// ===================
// © AngelaMos | 2026
// load-error.tsx
//
// Message for what could not be loaded, with a retry
//
// Names what is missing and why, and offers to ask again.
// The query functions throw an ApiError when a request fails
// and a ZodError when the answer does not have the expected
// shape, and only the first one has a message for users. Any
// other error comes from a page that broke, and is shown as
// it is.
// Pages show this in place of their content, because an empty
// dashboard of a detection system reads as an all-clear.
// Connects to core/api/errors, core/app/shell,
// pages/dashboard, pages/threats, pages/models
// ===================

import { ZodError } from 'zod'
import { ApiError } from '@/core/api'
import styles from './load-error.module.scss'

interface LoadErrorProps {
  subject: string
  error: unknown
  onRetry: () => void
}

function explain(error: unknown): string {
  if (error instanceof ApiError) {
    return error.getUserMessage()
  }
  if (error instanceof ZodError) {
    return 'The server sent an unexpected answer.'
  }
  return String(error)
}

export function LoadError({
  subject,
  error,
  onRetry,
}: LoadErrorProps): React.ReactElement {
  return (
    <div role="alert" className={styles.error}>
      <p className={styles.message}>
        Could not load {subject}. {explain(error)}
      </p>
      <button type="button" className={styles.retryBtn} onClick={() => onRetry()}>
        Retry
      </button>
    </div>
  )
}
