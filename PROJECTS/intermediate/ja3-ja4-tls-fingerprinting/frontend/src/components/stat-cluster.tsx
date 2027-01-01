// ===================
// ©AngelaMos | 2026
// stat-cluster.tsx
//
// Four numbers for the head of the scope page
//
// The first three come from the server: the fingerprints in the database, the
// alerts and the feeds. The fourth counts the fingerprints on the live stream.
// It starts at zero whenever the page is opened, also after a look at the intel
// page.
//
// Key components:
//   StatCluster - Takes fingerprintCount, the fourth number
//
// Connects to:
//   index.tsx (scope) - passes in the count of useLiveStream
//   index.ts (hooks) - useStats() loads the other three
//   events.ts - formatCount() shows a dash until they are there
// ===================

import { useStats } from '@/api/hooks'
import { formatCount } from '@/api/types'
import { cx } from './cx'
import styles from './stat-cluster.module.scss'

export function StatCluster({
  fingerprintCount,
  className,
}: {
  fingerprintCount: number
  className?: string
}): React.ReactElement {
  const { data } = useStats()
  const stats = [
    {
      value: data?.intel.total,
      label: 'intel corpus',
      sub: 'fingerprints held',
    },
    { value: data?.alert_total, label: 'alerts', sub: 'rules tripped' },
    {
      value: data?.intel.sources.length,
      label: 'feeds',
      sub: 'sources fused',
    },
    {
      value: fingerprintCount,
      label: 'fingerprints',
      sub: 'seen this session',
    },
  ]

  return (
    <div className={cx(styles.cluster, className)}>
      {stats.map((stat) => (
        <div key={stat.label} className={styles.stat}>
          <span className={styles.value}>{formatCount(stat.value)}</span>
          <span className={styles.label}>{stat.label}</span>
          <span className={styles.sub}>{stat.sub}</span>
        </div>
      ))}
    </div>
  )
}
