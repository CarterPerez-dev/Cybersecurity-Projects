// ===================
// © AngelaMos | 2026
// shell.tsx
//
// Root application shell around the router outlet, and what
// it shows in the place of a page
//
// Shell renders a full-page layout container around the
// react-router Outlet. PageError displays the message of an
// error, and its button loads the document again, because
// the browser remembers a file that it could not load.
// PageLoading shows a line of text
//
// Connects to:
//   routers.tsx        - mounted as parent route element, and
//                        as error and loading elements
//   shell.module.scss  - shell, content, error, loading
//                        layout styles
//   pages/             - rendered via Outlet
// ===================

import { Outlet, useRouteError } from 'react-router-dom'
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
        LOAD AGAIN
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
      <main className={styles.content}>
        <Outlet />
      </main>
    </div>
  )
}
