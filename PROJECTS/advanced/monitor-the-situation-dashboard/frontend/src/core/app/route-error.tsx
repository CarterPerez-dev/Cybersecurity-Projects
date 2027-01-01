// ===================
// ©AngelaMos | 2026
// route-error.tsx
//
// View that takes the place of a page that cannot be loaded or shown
//
// The files of a page have a hash in their names, and an update of the site
// replaces them. A tab that was opened before then asks for files that are gone.
// So for a file that could not be loaded, the view speaks of an update. For any
// other error it names the reason. The button loads the same address again, and
// with it the new version.
//
// Key exports:
//   RouteError - The message with the button
//   pageFile - Marks the error of a page whose file could not be loaded
//
// Connects to:
//   routers.tsx - puts the view around all routes, loads pages with pageFile()
// ===================

import { useRouteError } from 'react-router-dom'
import styles from './route-error.module.scss'

class PageFileError extends Error {}

export function pageFile<Page>(load: () => Promise<Page>): () => Promise<Page> {
  return () =>
    load().catch((cause: unknown) => {
      throw new PageFileError(String(cause), { cause })
    })
}

export function RouteError(): React.ReactElement {
  const error = useRouteError()

  return (
    <div className={styles.page}>
      {error instanceof PageFileError ? (
        <p>
          This page could not be loaded. The site may have been updated since you
          opened it.
        </p>
      ) : (
        <div>
          <p>This page cannot be shown.</p>
          <p className={styles.reason}>{String(error)}</p>
        </div>
      )}
      <button
        type="button"
        className={styles.reload}
        onClick={() => window.location.reload()}
      >
        Reload
      </button>
    </div>
  )
}
