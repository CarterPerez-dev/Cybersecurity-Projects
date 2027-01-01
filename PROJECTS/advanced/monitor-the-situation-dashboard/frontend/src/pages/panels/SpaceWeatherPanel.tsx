// ===================
// ©AngelaMos | 2026
// SpaceWeatherPanel.tsx
//
// Panel with the Kp index, the solar wind and the X-ray flux of the sun
//
// Bz says how far the magnetic field of the solar wind points north or, with a
// minus, south. Far to the south it opens the field of the earth to a storm. So
// a Bz of -10 nT or less is highlighted, like a Kp of 7 or more and an X-ray flux
// of class M or X. A value that the backend leaves out, because its reading is
// too old, is shown as a dash. KpBar draws the Kp index as nine segments.
//
// Connects to:
//   useSpaceWeather.ts - last readings from the snapshot or the WebSocket
//   useCollectors.ts - age of the last successful poll
//   Panel.tsx - frame around the values
//   Dashboard.tsx - renders the panel
// ===================

import { useCollectorStatus, useSpaceWeather } from '@/api/hooks'
import { Panel } from './Panel'
import styles from './SpaceWeatherPanel.module.scss'

const KP_SEGMENT_KEYS = [
  'kp-0',
  'kp-1',
  'kp-2',
  'kp-3',
  'kp-4',
  'kp-5',
  'kp-6',
  'kp-7',
  'kp-8',
] as const
const KP_ELEVATED_THRESHOLD = 7
const KP_DECIMALS = 1
const DENSITY_DECIMALS = 2
const BZ_ELEVATED_THRESHOLD_NT = -10
const BZ_FORMAT = new Intl.NumberFormat('en-US', {
  signDisplay: 'exceptZero',
  minimumFractionDigits: 1,
  maximumFractionDigits: 1,
})
const XRAY_FLUX_DECIMALS = 2
const XRAY_ELEVATED_PATTERN = /^[MX]/

export function SpaceWeatherPanel(): React.ReactElement {
  const sw = useSpaceWeather()
  const { isStale, lastTickAt } = useCollectorStatus('swpc')

  const kpElevated = sw.kp !== undefined && sw.kp >= KP_ELEVATED_THRESHOLD
  const bzElevated =
    sw.bz_gsm !== undefined && sw.bz_gsm <= BZ_ELEVATED_THRESHOLD_NT
  const xrayElevated =
    sw.xray_class !== undefined && XRAY_ELEVATED_PATTERN.test(sw.xray_class)
  return (
    <Panel
      title="SPACE WX"
      subtitle="SWPC"
      source="noaa swpc"
      accent="spacewx"
      rawHref="https://services.swpc.noaa.gov/"
      rawLabel="NOAA SWPC"
      isStale={isStale}
      lastTickAt={lastTickAt}
      batch
    >
      <div className={styles.row}>
        <span className={styles.label}>Kp Index</span>
        <span className={kpElevated ? styles.elevated : styles.value}>
          {sw.kp !== undefined ? sw.kp.toFixed(KP_DECIMALS) : '—'}
        </span>
        <KpBar kp={sw.kp} elevated={kpElevated} />
      </div>
      <div className={styles.row}>
        <span className={styles.label}>Solar Wind</span>
        <span className={styles.value}>
          {sw.speed_kms !== undefined ? `${Math.round(sw.speed_kms)} km/s` : '—'}
        </span>
        <span className={styles.value}>
          {sw.density !== undefined
            ? `${sw.density.toFixed(DENSITY_DECIMALS)} p/cc`
            : '—'}
        </span>
      </div>
      <div className={styles.row}>
        <span className={styles.label}>Bz GSM</span>
        <span className={bzElevated ? styles.elevated : styles.value}>
          {sw.bz_gsm !== undefined ? `${BZ_FORMAT.format(sw.bz_gsm)} nT` : '—'}
        </span>
      </div>
      <div className={styles.row}>
        <span className={styles.label}>X-Ray Flux</span>
        <span className={xrayElevated ? styles.elevated : styles.value}>
          {sw.xray_flux !== undefined
            ? sw.xray_flux.toExponential(XRAY_FLUX_DECIMALS)
            : '—'}
        </span>
        <span className={xrayElevated ? styles.elevated : styles.classLetter}>
          {sw.xray_class ?? '—'}
        </span>
      </div>
    </Panel>
  )
}

SpaceWeatherPanel.displayName = 'SpaceWeatherPanel'

interface KpBarProps {
  kp: number | undefined
  elevated: boolean
}

function KpBar({ kp, elevated }: KpBarProps): React.ReactElement {
  return (
    <div className={styles.kpBar}>
      {KP_SEGMENT_KEYS.map((key, i) => {
        const filled = kp !== undefined && i < Math.floor(kp)
        let cls: string
        if (!filled) {
          cls = styles.kpSegEmpty
        } else if (elevated) {
          cls = styles.kpSegElevated
        } else {
          cls = styles.kpSegFilled
        }
        return <div key={key} className={cls} />
      })}
    </div>
  )
}
