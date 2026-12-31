// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Scope page, the live view with all its panels
//
// The page holds the one live stream and passes it to the two parts that need
// it. The other panels load their own data. The stream ends when somebody
// leaves the page, so the messages and their count start over afterwards.
//
// Key components:
//   Component - The page, under the name that React Router looks for
//
// Connects to:
//   routers.tsx - loads it for /scope
//   index.ts (hooks) - has useLiveStream()
//   live-stream.tsx, stat-cluster.tsx - get the messages and the count
//   anomaly.tsx, distribution.tsx, alert-feed.tsx - load their own data
// ===================

import { useLiveStream } from '@/api/hooks'
import {
  AlertFeed,
  AnomalyHighlights,
  Distribution,
  LiveStream,
  StatCluster,
} from '@/components'
import styles from './scope.module.scss'

export function Component(): React.ReactElement {
  const live = useLiveStream()

  return (
    <div className={styles.page}>
      <section className={styles.masthead}>
        <img
          src="/assets/objects/xray-butterfly.png"
          alt=""
          className={styles.butterfly}
        />
        <div className={styles.headText}>
          <span className={styles.over}>passive tls surveillance / live</span>
          <h1 className={styles.title}>THE SCOPE</h1>
          <p className={styles.sub}>
            Fingerprints crossing the wire, scored against the corpus and read for
            the lie they tell.
          </p>
        </div>
        <StatCluster
          fingerprintCount={live.fingerprintCount}
          className={styles.stats}
        />
      </section>

      <section className={styles.grid}>
        <LiveStream
          feed={live.feed}
          connected={live.connected}
          fingerprintCount={live.fingerprintCount}
          className={styles.live}
        />
        <AnomalyHighlights className={styles.anomaly} />
        <Distribution className={styles.dist} />
        <AlertFeed className={styles.alerts} />
      </section>
    </div>
  )
}

Component.displayName = 'Scope'
