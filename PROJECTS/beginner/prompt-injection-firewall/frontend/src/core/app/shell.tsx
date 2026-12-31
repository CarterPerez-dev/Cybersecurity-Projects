// ===================
// ©AngelaMos | 2026
// shell.tsx
//
// Frame around the page, with a strip of fixed texts above and one below it
//
// The strips do not show the state of the firewall or of the server. A failed
// request does not get to PageError either, because the page shows it itself.
//
// Key components:
//   Shell - the frame
//   PageError - in place of a page that breaks or cannot be loaded
//   PageLoading - until the code of the first page is there
//
// Connects to:
//   routers.tsx - puts the page inside it
//   config.ts - COPY has the texts
// ===================

import { Outlet, useRouteError } from 'react-router-dom'
import { COPY } from '@/config'
import styles from './shell.module.scss'

export function PageError(): React.ReactElement {
  const error = useRouteError()
  const message = error instanceof Error ? error.message : String(error)
  return (
    <div className={styles.error}>
      <h2 className={styles.errorHeading}>{COPY.ERRORS.DEFAULT}</h2>
      <pre className={styles.errorBody}>{message}</pre>
      <button
        type="button"
        className={styles.reload}
        onClick={() => window.location.reload()}
      >
        {COPY.RELOAD}
      </button>
    </div>
  )
}

export function PageLoading(): React.ReactElement {
  return <div className={styles.loading}>{COPY.SUBMITTING}</div>
}

export function Shell(): React.ReactElement {
  return (
    <div className={styles.shell}>
      <div className={styles.sheet}>
        <header className={styles.strip}>
          <div className={styles.stripCell}>
            <span className={styles.stripKey}>{COPY.UNIT_ID}</span>
            <span className={styles.stripValue}>{COPY.UNIT_ROLE}</span>
          </div>
          <div className={styles.stripCell}>
            <span className={styles.stripKey}>{COPY.NODE}</span>
            <span className={styles.stripValue}>{COPY.NODE_STATE}</span>
          </div>
          <div className={`${styles.stripCell} ${styles.stripCellEnd}`}>
            <span className={styles.stripKey}>{COPY.ORIGIN}</span>
            <span className={styles.stripValue}>{COPY.ORIGIN_DETAIL}</span>
          </div>
        </header>

        <main className={styles.content}>
          <Outlet />
        </main>

        <footer className={styles.strip}>
          <span className={styles.stripValue}>{COPY.FOOTER_SPEC}</span>
          <span className={styles.stripValue}>{COPY.FOOTER_BUILD}</span>
          <span className={`${styles.stripValue} ${styles.stripCellEnd}`}>
            {COPY.FOOTER_MARK}
          </span>
        </footer>
      </div>
    </div>
  )
}
