// ©AngelaMos | 2026
// ISSPanel.tsx

import { useIssPosition } from '@/api/hooks'
import styles from './ISSPanel.module.scss'
import { Panel } from './Panel'

const STALE_AFTER_MS = 30_000
const COORDS_DECIMALS = 2
const ALT_DECIMALS = 0

export function ISSPanel(): React.ReactElement {
  const iss = useIssPosition()

  const lastTickAt = iss?.fetched_at
    ? new Date(iss.fetched_at).getTime()
    : undefined

  return (
    <Panel
      title="ISS"
      subtitle="POSITION"
      source="wheretheiss.at"
      accent="iss"
      rawHref="https://wheretheiss.at/"
      rawLabel="wheretheiss.at"
      lastTickAt={lastTickAt}
      staleAfterMs={STALE_AFTER_MS}
    >
      <div className={styles.row}>
        <span className={styles.label}>Lat, Lon</span>
        <span className={styles.value}>
          {iss
            ? `${iss.latitude.toFixed(COORDS_DECIMALS)}°, ${iss.longitude.toFixed(COORDS_DECIMALS)}°`
            : '—'}
        </span>
      </div>
      <div className={styles.row}>
        <span className={styles.label}>Alt</span>
        <span className={styles.value}>
          {iss ? `${iss.altitude.toFixed(ALT_DECIMALS)} km` : '—'}
        </span>
      </div>
      <div className={styles.row}>
        <span className={styles.label}>Vel</span>
        <span className={styles.value}>
          {iss ? `${Math.round(iss.velocity).toLocaleString()} km/h` : '—'}
        </span>
      </div>
    </Panel>
  )
}

ISSPanel.displayName = 'ISSPanel'
