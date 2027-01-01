// ===================
// ©AngelaMos | 2026
// StatusFooter.tsx
//
// Line at the bottom of the page with the state of every feed that it uses
//
// A live feed is judged by when its last event arrived, a polled one by the state
// of its collector. The dot is green for live, amber for polled and gray for
// stale. Beside it stands how long ago the last event or the last successful poll
// was. The line is hidden in presentation mode.
//
// Connects to:
//   useCoinbasePrices.ts, useIssPosition.ts - when the last event of each arrived
//   heartbeat.ts - when the last heartbeat arrived
//   freshness.ts - when a live feed counts as stale
//   useCollectors.ts - states of the polled feeds, and which sources are in use
//   StatusFooter.module.scss - leaves only failing feeds on phones in landscape
//   Dashboard.tsx - renders the line
// ===================

import {
  type FeedStatus,
  type OutageSource,
  useCoinbasePrices,
  useCollectors,
  useHasPrices,
  useIssPosition,
  useOutageSource,
} from '@/api/hooks'
import type { CollectorName } from '@/api/types'
import { useNow } from '@/lib/useNow'
import { type SourceKey, STALE_AFTER_MS } from '@/stores/freshness'
import { useHeartbeat } from '@/stores/heartbeat'
import { useUIStore } from '@/stores/ui'
import styles from './StatusFooter.module.scss'

const TICK_MS = 1_000
const LIVE_THRESHOLD_MS = 5_000
const AGE_BUCKET_MS = 5_000

interface LiveSource {
  key: SourceKey
  label: string
  hint: string
  isPrice?: boolean
}

interface PolledSource {
  collector: CollectorName
  label: string
  hint: string
}

const LIVE_SOURCES: readonly LiveSource[] = [
  { key: 'ws', label: 'WS', hint: 'WebSocket heartbeat' },
  {
    key: 'btc',
    label: 'BTC',
    hint: 'Coinbase WS · real-time',
    isPrice: true,
  },
  {
    key: 'eth',
    label: 'ETH',
    hint: 'Coinbase WS · real-time',
    isPrice: true,
  },
  { key: 'iss', label: 'ISS', hint: 'wheretheiss.at · real-time' },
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

function useLastEvents(): Record<SourceKey, number | null | undefined> {
  return {
    ws: useHeartbeat((s) => s.lastTs),
    btc: useCoinbasePrices('BTC-USD')?.seenAt,
    eth: useCoinbasePrices('ETH-USD')?.seenAt,
    iss: useIssPosition()?.seenAt,
  }
}

export function StatusFooter(): React.ReactElement | null {
  const lastEvents = useLastEvents()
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
          <LiveEntry
            key={src.label}
            src={src}
            last={lastEvents[src.key]}
            now={now}
          />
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
  last: number | null | undefined
  now: number
}

function LiveEntry({ src, last, now }: LiveEntryProps): React.ReactElement {
  const age = last ? now - last : null
  const isStale = age === null || age > STALE_AFTER_MS[src.key]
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
