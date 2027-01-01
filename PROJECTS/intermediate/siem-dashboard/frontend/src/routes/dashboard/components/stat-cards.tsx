// ===================
// ©AngelaMos | 2026
// stat-cards.tsx
//
// Four KPI metric cards showing total events, alerts, open alerts, and critical open ones
//
// Renders skeleton placeholder cards while data is loading, and the reason
// when it cannot be loaded.
//
// Key components:
//   StatCards - grid of four metric cards, accepts the overview query
//
// Connects to:
//   dashboard/index.tsx - passes the overview query
//   dashboard.types.ts - DashboardOverview type
//   page-state.tsx - Failure
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import type { DashboardOverview } from '@/api/types'
import { Failure } from '@/core/app/page-state'
import styles from './stat-cards.module.scss'

interface StatCardsProps {
  query: UseQueryResult<DashboardOverview, Error>
}

export function StatCards({ query }: StatCardsProps): React.ReactElement {
  const { data, error, isPending, isLoadingError, refetch } = query

  if (isPending) {
    return (
      <div className={styles.grid}>
        {Array.from({ length: 4 }, (_, i) => (
          <div key={`skel-${i}`} className={styles.card}>
            <div className={styles.skeleton} />
          </div>
        ))}
      </div>
    )
  }

  if (isLoadingError) {
    return (
      <div className={styles.card}>
        <Failure
          title="The totals could not be loaded"
          error={error}
          onRetry={refetch}
        />
      </div>
    )
  }

  const cards = [
    { label: 'Total Events', value: data.total_events },
    { label: 'Total Alerts', value: data.total_alerts },
    { label: 'Open Alerts', value: data.open_alerts },
    { label: 'Critical Open', value: data.critical_alerts },
  ]

  return (
    <div className={styles.grid}>
      {cards.map((card) => (
        <div key={card.label} className={styles.card}>
          <span className={styles.value}>{card.value.toLocaleString()}</span>
          <span className={styles.label}>{card.label}</span>
        </div>
      ))}
    </div>
  )
}
