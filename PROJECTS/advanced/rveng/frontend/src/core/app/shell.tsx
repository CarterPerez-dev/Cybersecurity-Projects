// ===================
// ©AngelaMos | 2026
// shell.tsx
//
// Frame around every page, with the name of the app as a link to the list
//
// A failed request does not get to PageError, because the pages show it
// themselves.
//
// Key components:
//   Shell - renders the page of the current route below its header
//   PageError - in place of a page that breaks or cannot be loaded
//   PageLoading - until the code of the first page is there
//
// Connects to:
//   routers.tsx - puts both pages inside it
//   config.ts - ROUTES.HOME is where the name leads
// ===================

import { Link, Outlet, useRouteError } from 'react-router-dom'
import { ROUTES } from '@/config'
import styles from './shell.module.scss'

export function PageError(): React.ReactElement {
  const error = useRouteError()
  const message = error instanceof Error ? error.message : String(error)
  return (
    <div className={styles.error}>
      <h2>Something went wrong</h2>
      <pre>{message}</pre>
      <button
        type="button"
        className={styles.reload}
        onClick={() => window.location.reload()}
      >
        Load again
      </button>
    </div>
  )
}

export function PageLoading(): React.ReactElement {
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
        <Outlet />
      </main>
    </div>
  )
}
