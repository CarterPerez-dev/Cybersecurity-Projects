// ===================
// ©AngelaMos | 2026
// top-sources.tsx
//
// Horizontal bar list ranking the top source IPs by event count
//
// Bar width is calculated as a percentage of the highest count in the dataset.
// Loading, failed, and empty states are handled before rendering the bar list.
//
// Key components:
//   TopSources - ranked bar list panel, accepts the top sources query
//
// Connects to:
//   dashboard/index.tsx - passes the top sources query
//   dashboard.types.ts - TopSource type
//   page-state.tsx - Failure
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import type { TopSource } from '@/api/types'
import { Failure } from '@/core/app/page-state'
import styles from './top-sources.module.scss'

interface TopSourcesProps {
  query: UseQueryResult<TopSource[], Error>
}

export function TopSources({ query }: TopSourcesProps): React.ReactElement {
  const { data, error, isLoadingError, refetch } = query

  if (!data) {
    return (
      <div className={styles.panel}>
        <h3 className={styles.title}>Top Sources</h3>
        {isLoadingError ? (
          <Failure
            title="The top sources could not be loaded"
            error={error}
            onRetry={refetch}
          />
        ) : (
          <div className={styles.skeleton} />
        )}
      </div>
    )
  }

  if (data.length === 0) {
    return (
      <div className={styles.panel}>
        <h3 className={styles.title}>Top Sources</h3>
        <div className={styles.empty}>No data</div>
      </div>
    )
  }

  const maxCount = Math.max(...data.map((d) => d.count))

  return (
    <div className={styles.panel}>
      <h3 className={styles.title}>Top Sources</h3>
      <div className={styles.bars}>
        {data.map((source) => (
          <div key={source.source_ip} className={styles.barRow}>
            <span className={styles.barLabel}>{source.source_ip}</span>
            <div className={styles.barTrack}>
              <div
                className={styles.barFill}
                style={{ width: `${(source.count / maxCount) * 100}%` }}
              />
            </div>
            <span className={styles.barCount}>
              {source.count.toLocaleString()}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
