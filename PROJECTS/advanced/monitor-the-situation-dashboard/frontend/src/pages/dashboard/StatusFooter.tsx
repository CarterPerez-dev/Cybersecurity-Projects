// ===================
// ©AngelaMos | 2026
// StatusFooter.tsx
//
// Line at the bottom of the page with the state of every feed
//
// A live feed is judged by the time since its last event, a polled one by the
// state of its collector. The dot is green for live, amber for polled and gray
// for stale. Beside it stands how long ago the last event or the last successful
// poll was. The line is hidden in presentation mode.
//
// Connects to:
//   freshness.ts - when the last event of each live feed arrived
//   useCollectors.ts - states of the polled feeds, and which sources are in use
//   StatusFooter.module.scss - leaves only failing feeds on phones in landscape
//   Dashboard.tsx - renders the line
// ===================

import {
  type FeedStatus,
  type OutageSource,
  useCollectors,
  useHasPrices,
  useOutageSource,
} from '@/api/hooks'
import type { CollectorName } from '@/api/types'
import { useNow } from '@/lib/useNow'
import { type SourceKey, useFreshness } from '@/stores/freshness'
import { useUIStore } from '@/stores/ui'
import styles from './StatusFooter.module.scss'

const TICK_MS = 1_000
const LIVE_THRESHOLD_MS = 5_000
const AGE_BUCKET_MS = 5_000

interface LiveSource {
  key: SourceKey
  label: string
  staleAfterMs: number
  hint: string
  isPrice?: boolean
}

interface PolledSource {
  collector: CollectorName
  label: string
  hint: string
}

const LIVE_SOURCES: readonly LiveSource[] = [
  {
    key: 'ws',
    label: 'WS',
    staleAfterMs: 10_000,
    hint: 'WebSocket heartbeat',
  },
  {
    key: 'btc',
    label: 'BTC',
    staleAfterMs: 90_000,
    hint: 'Coinbase WS · real-time',
    isPrice: true,
  },
  {
    key: 'eth',
    label: 'ETH',
    staleAfterMs: 90_000,
    hint: 'Coinbase WS · real-time',
    isPrice: true,
  },
  {
    key: 'iss',
    label: 'ISS',
    staleAfterMs: 60_000,
    hint: 'wheretheiss.at · real-time',
  },
] as const

const OUTAGE_HINTS: Record<OutageSource, string> = {
  cfradar: 'Cloudflare Radar',
  ioda: 'Georgia Tech IODA',
}

const polledSources = (outages: OutageSource): readonly PolledSource[] => [
  { collector: 'swpc', label: 'SWPC', hint: 'NOAA SWPC' },
  { collector: 'usgs', label: 'USGS', hint: 'USGS earthquake feed' },
  { collector: 'cve', label: 'NVD', hint: 'NVD CVE 2.0 + FIRST EPSS' },
  { collector: 'kev', label: 'KEV', hint: 'CISA KEV catalog' },
  { collector: 'ransomware', label: 'RANSOM', hint: 'ransomware.live' },
  { collector: 'cfradar', label: 'BGP', hint: 'Cloudflare Radar' },
  { collector: outages, label: 'OUTAGE', hint: OUTAGE_HINTS[outages] },
  { collector: 'dshield', label: 'DSHIELD', hint: 'DShield / ISC SANS' },
  { collector: 'wikipedia', label: 'WIKI', hint: 'Wikipedia ITN' },
  { collector: 'gdelt', label: 'GDELT', hint: 'GDELT news themes' },
]

const MS_PER_S = 1_000
const S_PER_M = 60
const S_PER_H = 3_600

export function StatusFooter(): React.ReactElement | null {
  const ts = useFreshness((s) => s.ts)
  const statusOf = useCollectors()
  const outageSource = useOutageSource()
  const hasPrices = useHasPrices()
  const isPresentation = useUIStore((s) => s.presentationMode)
  const now = useNow(TICK_MS)

  if (isPresentation) return null

  return (
    <footer className={styles.bar}>
      <span className={styles.brand}>SOURCE FEED</span>
      <span className={styles.sep} aria-hidden>
        ·
      </span>
      <span className={styles.list}>
        {LIVE_SOURCES.filter((src) => hasPrices || !src.isPrice).map((src) => (
          <LiveEntry key={src.label} src={src} last={ts[src.key]} now={now} />
        ))}
        {polledSources(outageSource).map((src) => (
          <PolledEntry
            key={src.label}
            src={src}
            status={statusOf(src.collector)}
            now={now}
          />
        ))}
      </span>
      <span className={styles.legend} aria-hidden="true">
        <span className={`${styles.legendDot} ${styles.live}`} aria-hidden />
        <span className={styles.legendLabel}>live</span>
        <span className={styles.legendSep} aria-hidden>
          ·
        </span>
        <span className={`${styles.legendDot} ${styles.batch}`} aria-hidden />
        <span className={styles.legendLabel}>batch</span>
        <span className={styles.legendSep} aria-hidden>
          ·
        </span>
        <span className={`${styles.legendDot} ${styles.stale}`} aria-hidden />
        <span className={styles.legendLabel}>stale</span>
      </span>
    </footer>
  )
}

StatusFooter.displayName = 'StatusFooter'

interface LiveEntryProps {
  src: LiveSource
  last: number | undefined
  now: number
}

function LiveEntry({ src, last, now }: LiveEntryProps): React.ReactElement {
  const age = last === undefined ? null : now - last
  const isStale = age === null || age > src.staleAfterMs
  const isLive = age !== null && age < LIVE_THRESHOLD_MS
  return (
    <span className={styles.entry}>
      <span
        className={`${styles.dot} ${isStale ? styles.stale : styles.live}`}
        aria-hidden
      />
      <span className={styles.label} title={src.hint}>
        {src.label}
      </span>
      <span className={isLive ? styles.liveText : styles.age}>
        {isLive ? 'live' : fmtAge(age)}
      </span>
    </span>
  )
}

interface PolledEntryProps {
  src: PolledSource
  status: FeedStatus
  now: number
}

function PolledEntry({ src, status, now }: PolledEntryProps): React.ReactElement {
  const { isStale, lastTickAt, intervalSeconds } = status
  const hint =
    intervalSeconds === undefined
      ? src.hint
      : `${src.hint} · polls every ${fmtAge(intervalSeconds * MS_PER_S)}`
  return (
    <span
      className={isStale ? `${styles.entry} ${styles.failing}` : styles.entry}
    >
      <span
        className={`${styles.dot} ${isStale === false ? styles.batch : styles.stale}`}
        aria-hidden
      />
      <span className={styles.label} title={hint}>
        {src.label}
      </span>
      <span className={styles.age}>
        {fmtAge(lastTickAt === undefined ? null : now - lastTickAt)}
      </span>
    </span>
  )
}

function fmtAge(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return '—'
  const bucketed = Math.floor(ms / AGE_BUCKET_MS) * AGE_BUCKET_MS
  const s = Math.floor(bucketed / MS_PER_S)
  if (s < S_PER_M) return `${s}s`
  if (s < S_PER_H) return `${Math.floor(s / S_PER_M)}m`
  return `${Math.floor(s / S_PER_H)}h`
}
