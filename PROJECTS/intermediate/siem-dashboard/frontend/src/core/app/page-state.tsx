// ===================
// ©AngelaMos | 2026
// page-state.tsx
//
// What a page shows while it has nothing to show
//
// Failure says what went wrong and offers to try again. Pages and panels use
// it when their data cannot be loaded, in a single line where only a filter
// is missing, and PageError uses it when a page itself breaks. PageError
// reloads the whole document, because the router asks only once for the file
// of a page and remembers when that failed.
//
// Key components:
//   Loading - stands in until the first page has arrived
//   Failure - a title, the reason, and a button to try again
//   PageError - error element of the routes
//
// Connects to:
//   router.tsx - mounts Loading and PageError
//   routes/ - every page that loads data shows Failure
// ===================

import { useRouteError } from 'react-router-dom'
import styles from './page-state.module.scss'

interface FailureProps {
  title: string
  error: unknown
  onRetry: () => unknown
  isInline?: boolean
}

export function Loading(): React.ReactElement {
  return <div className={styles.loading}>Loading...</div>
}

export function Failure({
  title,
  error,
  onRetry,
  isInline = false,
}: FailureProps): React.ReactElement {
  return (
    <div className={isInline ? styles.inline : styles.failure} role="alert">
      <p className={styles.title}>{title}</p>
      <p className={styles.reason}>
        {error instanceof Error ? error.message : String(error)}
      </p>
      <button type="button" className={styles.retry} onClick={() => onRetry()}>
        Try again
      </button>
    </div>
  )
}

export function PageError(): React.ReactElement {
  return (
    <Failure
      title="This page could not be shown"
      error={useRouteError()}
      onRetry={() => window.location.reload()}
    />
  )
}
