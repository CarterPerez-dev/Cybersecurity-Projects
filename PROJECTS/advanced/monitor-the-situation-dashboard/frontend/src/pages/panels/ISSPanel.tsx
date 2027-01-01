// ===================
// ©AngelaMos | 2026
// ISSPanel.tsx
//
// Panel with the current position, altitude and speed of the ISS
//
// Shows the last answer of wheretheiss.at that the backend has passed on, or
// dashes as long as there is none. The dot turns gray when no other one has
// arrived for 30 seconds.
//
// Connects to:
//   useIssPosition.ts - last position from the snapshot or the WebSocket
//   freshness.ts - has the limit for the dot
//   Panel.tsx - frame around the values
//   Dashboard.tsx - renders the panel
// ===================

import { useIssPosition } from '@/api/hooks'
import { STALE_AFTER_MS } from '@/stores/freshness'
import styles from './ISSPanel.module.scss'
import { Panel } from './Panel'

const COORDS_DECIMALS = 2
const ALT_DECIMALS = 0

export function ISSPanel(): React.ReactElement {
  const iss = useIssPosition()

  return (
    <Panel
      title="ISS"
      subtitle="POSITION"
      source="wheretheiss.at"
      accent="iss"
      rawHref="https://wheretheiss.at/"
      rawLabel="wheretheiss.at"
      lastTickAt={iss?.seenAt}
      staleAfterMs={STALE_AFTER_MS.iss}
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
