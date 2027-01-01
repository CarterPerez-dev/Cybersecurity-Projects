// ===================
// ©AngelaMos | 2026
// shell.tsx
//
// Frame around the page, with a strip of fixed texts above and one below it
//
// The strips do not show the state of the firewall or of the server. An error
// that the page throws while it renders takes the place of the page. A failed
// request does not get here. The loading text never shows so far, because React
// Router loads the code of the page before it renders the frame.
//
// Connects to:
//   routers.tsx - puts the page inside it
//   config.ts - COPY has the texts
// ===================

import { Suspense } from 'react'
import { ErrorBoundary, type FallbackProps } from 'react-error-boundary'
import { Outlet } from 'react-router-dom'
import { COPY } from '@/config'
import styles from './shell.module.scss'

function ShellErrorFallback({ error }: FallbackProps): React.ReactElement {
  const message = error instanceof Error ? error.message : String(error)
  return (
    <div className={styles.error}>
      <h2 className={styles.errorHeading}>{COPY.ERRORS.DEFAULT}</h2>
      <pre className={styles.errorBody}>{message}</pre>
    </div>
  )
}

function ShellLoading(): React.ReactElement {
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
          <ErrorBoundary FallbackComponent={ShellErrorFallback}>
            <Suspense fallback={<ShellLoading />}>
              <Outlet />
            </Suspense>
          </ErrorBoundary>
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
