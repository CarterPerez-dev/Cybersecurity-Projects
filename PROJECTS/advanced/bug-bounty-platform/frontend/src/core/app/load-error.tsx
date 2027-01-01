// ===================
// © AngelaMos | 2026
// load-error.tsx
//
// Message in place of something that could not be loaded, with a way to retry
//
// A 404 means that it does not exist, and trying again does not help then. So
// does a 422, because the API takes no such address. The hooks for programs and
// reports know most of these without asking. Every other error says what has
// failed and why. An error that is no ApiError comes from an answer with another
// shape or from a page that broke, and its own message is all there is to say.
//
// Key components:
//   LoadError - the message, and the button unless nothing can be there
//
// Connects to:
//   errors.ts - ApiError has the code, and a reason for the user
//   usePrograms.ts, useReports.ts - end in createNotFound without a request
//   shell.tsx - PageError shows it in place of a page that crashed
//   comments.tsx and the pages - show it in place of their data
// ===================

import { ApiError, ApiErrorCode } from '@/core/api'
import styles from './load-error.module.scss'

const NOTHING_THERE: readonly ApiErrorCode[] = [
  ApiErrorCode.NOT_FOUND,
  ApiErrorCode.VALIDATION_ERROR,
]

interface LoadErrorProps {
  subject: string
  error: unknown
  onRetry: () => unknown
}

function getReason(error: unknown): string {
  if (error instanceof ApiError) return error.getUserMessage()
  return error instanceof Error ? error.message : String(error)
}

export function LoadError({
  subject,
  error,
  onRetry,
}: LoadErrorProps): React.ReactElement {
  if (error instanceof ApiError && NOTHING_THERE.includes(error.code)) {
    return (
      <div role="alert" className={styles.error}>
        <p className={styles.message}>
          {subject.charAt(0).toUpperCase() + subject.slice(1)} not found
        </p>
      </div>
    )
  }

  return (
    <div role="alert" className={styles.error}>
      <p className={styles.message}>Failed to load {subject}</p>
      <p className={styles.reason}>{getReason(error)}</p>
      <button type="button" className={styles.retryBtn} onClick={() => onRetry()}>
        Try Again
      </button>
    </div>
  )
}
