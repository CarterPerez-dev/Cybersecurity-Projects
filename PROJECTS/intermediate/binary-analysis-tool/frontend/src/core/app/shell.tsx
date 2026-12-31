// ===================
// © AngelaMos | 2026
// shell.tsx
//
// Root application shell with error boundary and
// suspense wrapper around the router outlet
//
// Shell renders a full-page layout container with an
// ErrorBoundary (ShellErrorFallback displays the error
// message) wrapping a Suspense boundary (ShellLoading
// shows a line of text) around the react-router Outlet.
// ShellErrorFallback gets the errors that a page throws
// while it renders. The router loads the code of a page
// before it renders it, so ShellLoading is only for a
// page that suspends, and none does yet. A page whose
// code cannot be loaded gets the error screen of
// react-router
//
// Connects to:
//   routers.tsx        - mounted as parent route element
//   shell.module.scss  - shell, content, error, loading
//                        layout styles
//   pages/             - rendered via Outlet
// ===================

import { Suspense } from 'react'
import { ErrorBoundary, type FallbackProps } from 'react-error-boundary'
import { Outlet } from 'react-router-dom'
import styles from './shell.module.scss'

function ShellErrorFallback({ error }: FallbackProps): React.ReactElement {
  const message = error instanceof Error ? error.message : String(error)
  return (
    <div className={styles.error}>
      <h2>Something went wrong</h2>
      <pre>{message}</pre>
    </div>
  )
}

function ShellLoading(): React.ReactElement {
  return <div className={styles.loading}>Loading...</div>
}

export function Shell(): React.ReactElement {
  return (
    <div className={styles.shell}>
      <main className={styles.content}>
        <ErrorBoundary FallbackComponent={ShellErrorFallback}>
          <Suspense fallback={<ShellLoading />}>
            <Outlet />
          </Suspense>
        </ErrorBoundary>
      </main>
    </div>
  )
}
