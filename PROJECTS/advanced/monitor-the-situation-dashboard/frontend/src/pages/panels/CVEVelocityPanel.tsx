// ===================
// ©AngelaMos | 2026
// CVEVelocityPanel.tsx
//
// Panel with the number of new CVEs and the ones most likely to be exploited
//
// The counters show how many CVEs were published in the last 1, 6 and 24 hours,
// and the sparkline shows it hour by hour. The table has the five recent CVEs
// with the highest EPSS percentile, and a badge on those in the CISA KEV catalog.
//
// Connects to:
//   useCveData.ts - recently changed CVEs with their EPSS percentile
//   useCveVelocity.ts - number of CVEs published in each of the last 24 hours
//   useCollectors.ts - age of the last successful poll
//   KPI.tsx, Sparkline.tsx - draw the counters and the line
//   Panel.tsx - frame around all of it
//   Dashboard.tsx - renders the panel
// ===================

import { useMemo } from 'react'
import { useCollectorStatus, useCveData, useCveVelocity } from '@/api/hooks'
import type { CveEvent } from '@/api/types'
import { useNow } from '@/lib/useNow'
import styles from './CVEVelocityPanel.module.scss'
import { Panel } from './Panel'
import { KPI } from './shared/KPI'
import { Sparkline } from './shared/Sparkline'

const CVE_ROW_LIMIT = 5
const UNSCORED = -1
const SPARKLINE_WIDTH = 280
const SPARKLINE_HEIGHT = 28
const MS_PER_HOUR = 3_600_000
const MS_PER_MINUTE = 60_000
const HOURS_PER_DAY = 24

export function CVEVelocityPanel(): React.ReactElement {
  const { items } = useCveData()
  const hourly = useCveVelocity()
  const { isStale, lastTickAt } = useCollectorStatus('cve')
  const likeliest = useMemo(
    () => [...items].sort(byExploitLikelihood).slice(0, CVE_ROW_LIMIT),
    [items]
  )
  const now = useNow(MS_PER_MINUTE)

  return (
    <Panel
      title="CVE"
      subtitle="VELOCITY + EPSS"
      source="nvd · first.org"
      accent="cve"
      rawHref="https://nvd.nist.gov/"
      rawLabel="NVD CVE 2.0"
      isStale={isStale}
      lastTickAt={lastTickAt}
      batch
    >
      <div className={styles.kpis}>
        <KPI label="1H" value={countLast(hourly, 1)} />
        <KPI label="6H" value={countLast(hourly, 6)} />
        <KPI label="24H" value={countLast(hourly, HOURS_PER_DAY)} />
      </div>
      <div className={styles.spark}>
        <Sparkline
          data={hourly ?? []}
          width={SPARKLINE_WIDTH}
          height={SPARKLINE_HEIGHT}
        />
      </div>
      <table className={styles.recent}>
        <thead>
          <tr>
            <th className={styles.cveId}>CVE</th>
            <th className={styles.severity}>Sev</th>
            <th className={styles.epss}>EPSS</th>
            <th className={styles.ago}>Ago</th>
          </tr>
        </thead>
        <tbody>
          {likeliest.map((c) => (
            <tr key={c.CveID}>
              <td className={styles.cveId}>
                {c.CveID}
                {c.InKEV && (
                  <span className={styles.kev} title="In the CISA KEV catalog">
                    KEV
                  </span>
                )}
              </td>
              <td className={styles.severity}>{c.Severity}</td>
              <td className={styles.epss}>{fmtEpss(c.EPSSPercentile)}</td>
              <td className={styles.ago}>{fmtAgo(c.Published, now)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  )
}

CVEVelocityPanel.displayName = 'CVEVelocityPanel'

function byExploitLikelihood(a: CveEvent, b: CveEvent): number {
  return (b.EPSSPercentile ?? UNSCORED) - (a.EPSSPercentile ?? UNSCORED)
}

function countLast(hourly: number[] | undefined, hours: number): number | string {
  if (!hourly) return '—'
  return hourly.slice(-hours).reduce((sum, count) => sum + count, 0)
}

function parseTs(iso: string): number | null {
  const t = new Date(iso).getTime()
  return Number.isFinite(t) ? t : null
}

function fmtEpss(percentile: number | null): string {
  if (percentile === null) return '—'
  return `${(percentile * 100).toFixed(1)}%`
}

function fmtAgo(iso: string, now: number): string {
  const t = parseTs(iso)
  if (t === null) return '—'
  const diffMs = now - t
  if (diffMs < MS_PER_HOUR) {
    const m = Math.floor(diffMs / MS_PER_MINUTE)
    return `${Math.max(m, 0)}m`
  }
  if (diffMs < HOURS_PER_DAY * MS_PER_HOUR) {
    const h = Math.floor(diffMs / MS_PER_HOUR)
    const mins = Math.floor((diffMs % MS_PER_HOUR) / MS_PER_MINUTE)
    return mins > 0 ? `${h}h${mins}m` : `${h}h`
  }
  const d = Math.floor(diffMs / (HOURS_PER_DAY * MS_PER_HOUR))
  return `${d}d`
}
