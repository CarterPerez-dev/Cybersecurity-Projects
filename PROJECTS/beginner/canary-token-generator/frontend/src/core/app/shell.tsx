// ===================
// ©AngelaMos | 2026
// shell.tsx
//
// What the app shows in place of a page that cannot be shown
//
// Usually the code of the page did not arrive. An open tab asks for the files
// of the version it was loaded with, and a new deployment has replaced them. A
// page that throws while it renders ends up here as well. In both cases loading
// everything again can help, and that is what the button does.
//
// Key components:
//   PageError - Looks like a page of its own, and logs the error
//
// Connects to:
//   routers.tsx - shows it for every route, and brings its code along
//   notfound.module.scss - the two pages look the same
// ===================

import { useEffect } from 'react'
import { useRouteError } from 'react-router-dom'
import { Button, Strip, StripItem } from '@/components'
import styles from '@/pages/notfound/notfound.module.scss'

export function PageError(): React.ReactElement {
  const error = useRouteError()

  useEffect(() => {
    console.error(error)
  }, [error])

  return (
    <div className={styles.page}>
      <Strip>
        <StripItem label="FIELD STATION">canary</StripItem>
        <StripItem label="STATUS" inverted>
          page lost
        </StripItem>
      </Strip>
      <main className={styles.body}>
        <p className={styles.index}>NOT SHOWN · PAGE</p>
        <h1 className={styles.headline}>THIS PAGE GOT LOST</h1>
        <p className={styles.purpose}>
          It could not be loaded or shown. The connection may be down, or the
          server has a new version since you opened this tab. Your tokens are not
          affected.
        </p>
        <div>
          <Button onClick={() => window.location.reload()}>Load again</Button>
        </div>
      </main>
    </div>
  )
}
