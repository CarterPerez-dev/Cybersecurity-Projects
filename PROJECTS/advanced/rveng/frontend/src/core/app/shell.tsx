// ===================
// ©AngelaMos | 2026
// shell.tsx
//
// Frame around every page, with the name of the app as a link to the list
//
// If a page throws while it renders, the error takes its place. It stays there
// until somebody reloads, even if another page is opened. A failed request does
// not end up here. ShellLoading never shows so far, because React Router loads
// the code of a page before it renders it.
//
// Key components:
//   Shell - renders the page of the current route below its header
//
// Connects to:
//   routers.tsx - puts both pages inside it
//   config.ts - ROUTES.HOME is where the name leads
// ===================

import { Suspense } from 'react'
import { ErrorBoundary, type FallbackProps } from 'react-error-boundary'
import { Link, Outlet } from 'react-router-dom'
import { ROUTES } from '@/config'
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
      <header className={styles.header}>
        <Link to={ROUTES.HOME} className={styles.brand}>
          rveng
        </Link>
        <span className={styles.tag}>reverse-engineering lab</span>
      </header>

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
