// ===================
// © AngelaMos | 2026
// index.tsx
//
// Dashboard page with stats overview, severity distribution,
// alert feed, and ranked lists
//
// Exports a lazy-loaded Component (displayName
// DashboardPage) that fetches useStats, useModelStatus, and
// useAlerts. Renders a stat row (threats detected, stored,
// high severity count, detection mode), a proportional
// SeverityBar with colored segments and a SeverityLegend for
// HIGH and MEDIUM, because nothing below is stored,
// a live AlertFeed capped at 360px, and two RankedList
// panels for top source IPs and most attacked paths. Shows
// a WebSocket connection error banner when present, and a
// LoadError in the place of the numbers if loading failed and
// there are no statistics to show. The feed is on the page all
// the time. It needs no database, so it goes on when nothing
// else can be loaded, and then has the width of the lists as
// well. Connects to api/hooks/useStats, api/hooks/useModels,
// api/hooks/useAlerts, components/alert-feed,
// components/load-error, components/stat-card
// ===================

import { useAlerts, useModelStatus, useStats } from '@/api/hooks'
import type { ModelStatus, StatsResponse } from '@/api/types'
import { AlertFeed, LoadError, StatCard } from '@/components'
import type { ApiError } from '@/core/api'
import styles from './dashboard.module.scss'

function SeverityBar({
  high,
  medium,
}: {
  high: number
  medium: number
}): React.ReactElement {
  const total = high + medium
  if (total === 0) {
    return <div className={styles.severityBarEmpty}>No threats stored</div>
  }

  return (
    <div className={styles.severityBar}>
      <div
        className={styles.severityHigh}
        style={{ width: `${(high / total) * 100}%` }}
      />
      <div
        className={styles.severityMedium}
        style={{ width: `${(medium / total) * 100}%` }}
      />
    </div>
  )
}

function SeverityLegend({
  high,
  medium,
}: {
  high: number
  medium: number
}): React.ReactElement {
  return (
    <div className={styles.legend}>
      <span className={styles.legendItem}>
        <span className={`${styles.legendDot} ${styles.dotHigh}`} />
        High: {high}
      </span>
      <span className={styles.legendItem}>
        <span className={`${styles.legendDot} ${styles.dotMedium}`} />
        Medium: {medium}
      </span>
    </div>
  )
}

function RankedList({
  title,
  items,
}: {
  title: string
  items: { label: string; count: number }[]
}): React.ReactElement {
  return (
    <div className={styles.rankedList}>
      <h3 className={styles.rankedTitle}>{title}</h3>
      {items.length === 0 ? (
        <span className={styles.emptyText}>None</span>
      ) : (
        <ol className={styles.rankedItems}>
          {items.map((item) => (
            <li key={item.label} className={styles.rankedItem}>
              <span className={styles.rankedLabel}>{item.label}</span>
              <span className={styles.rankedCount}>{item.count}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  )
}

function Numbers({
  stats,
  modelStatus,
  modelError,
}: {
  stats: StatsResponse
  modelStatus: ModelStatus | undefined
  modelError: ApiError | null
}): React.ReactElement {
  const { high, medium } = stats.severity_breakdown

  return (
    <>
      <div className={styles.statRow}>
        <StatCard label="Threats Detected" value={stats.threats_detected} />
        <StatCard
          label="Threats Stored"
          value={stats.threats_stored}
          sublabel="Scans and floods once per 10 minutes"
        />
        <StatCard
          label="High Severity"
          value={high}
          sublabel={`of ${stats.threats_stored} stored`}
        />
        <StatCard
          label="Detection Mode"
          value={modelStatus?.detection_mode ?? (modelError ? 'unknown' : '...')}
          sublabel={
            modelStatus &&
            (modelStatus.models_loaded ? 'Models loaded' : 'Rules only')
          }
        />
      </div>

      <div className={styles.severitySection}>
        <SeverityBar high={high} medium={medium} />
        <SeverityLegend high={high} medium={medium} />
      </div>
    </>
  )
}

function RankedLists({ stats }: { stats: StatsResponse }): React.ReactElement {
  return (
    <div className={styles.lists}>
      <RankedList
        title="Top Source IPs"
        items={stats.top_source_ips.map((ip) => ({
          label: ip.source_ip,
          count: ip.count,
        }))}
      />
      <RankedList
        title="Top Attacked Paths"
        items={stats.top_attacked_paths.map((p) => ({
          label: p.path,
          count: p.count,
        }))}
      />
    </div>
  )
}

export function Component(): React.ReactElement {
  const { data: stats, error: statsError, refetch } = useStats()
  const { data: modelStatus, error: modelError } = useModelStatus()
  const { alerts, isConnected, connectionError } = useAlerts()

  return (
    <div className={styles.page}>
      {stats && (
        <Numbers
          stats={stats}
          modelStatus={modelStatus}
          modelError={modelError}
        />
      )}
      {!stats &&
        (statsError ? (
          <LoadError
            subject="the statistics"
            error={statsError}
            onRetry={refetch}
          />
        ) : (
          <div className={styles.loading}>Loading dashboard...</div>
        ))}

      <div className={styles.bottomRow}>
        <AlertFeed alerts={alerts} isConnected={isConnected} maxHeight="360px" />
        {stats && <RankedLists stats={stats} />}
      </div>

      {connectionError && <div className={styles.wsError}>{connectionError}</div>}
    </div>
  )
}

Component.displayName = 'DashboardPage'
