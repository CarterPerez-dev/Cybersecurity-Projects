// ===================
// © AngelaMos | 2026
// index.tsx
//
// Page of one challenge, with a link back to the list
//
// The id of the challenge comes from the address. It is also the key of
// Workspace, so every challenge starts with an empty form and the first tab.
//
// Key components:
//   Component - the page, under the name that React Router looks for
//
// Connects to:
//   routers.tsx - loads it for /c/:cid
//   Workspace.tsx - has everything below the link
//   config.ts - ROUTES.HOME is where the link leads
// ===================

import { Link, useParams } from 'react-router-dom'
import { Workspace } from '@/components'
import { ROUTES } from '@/config'
import styles from './workspace.module.scss'

export function Component(): React.ReactElement {
  const { cid } = useParams<{ cid: string }>()

  if (!cid) {
    return <div className={styles.page}>No challenge selected</div>
  }

  return (
    <div className={styles.page}>
      <Link to={ROUTES.HOME} className={styles.back}>
        Back to challenges
      </Link>
      <Workspace key={cid} cid={cid} />
    </div>
  )
}

Component.displayName = 'ChallengeWorkspace'
