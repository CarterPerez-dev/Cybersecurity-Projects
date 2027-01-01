// ===================
// AngelaMos | 2026
// index.tsx
//
// Admin page with the statistics of the platform, at /admin
//
// One request brings all numbers. The server counts researchers and companies
// by the role of their accounts, and a bounty as paid once the report is
// accepted. A status that no report has is missing from the list.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   useAdmin.ts - usePlatformStats loads the numbers
//   report.types.ts, money.ts - names of the states, and formatMoney
//   load-error.tsx - says why there is nothing to show
//   routers.tsx - loads the page for admins
// ===================

import { usePlatformStats } from '@/api/hooks'
import { REPORT_STATUS_LABELS, type ReportStatus } from '@/api/types'
import { LoadError } from '@/core/app/load-error'
import { formatMoney } from '@/core/lib'
import styles from './stats.module.scss'

export function Component(): React.ReactElement {
  const { data: stats, error, refetch } = usePlatformStats()

  if (!stats) {
    return (
      <div className={styles.page}>
        {error ? (
          <LoadError
            subject="platform statistics"
            error={error}
            onRetry={refetch}
          />
        ) : (
          <div className={styles.loading}>Loading stats...</div>
        )}
      </div>
    )
  }

  return (
    <div className={styles.page}>
      <div className={styles.header}>
        <h1 className={styles.title}>Platform Statistics</h1>
      </div>

      <div className={styles.statsGrid}>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Total Users</span>
          <span className={styles.statValue}>{stats.total_users}</span>
        </div>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Researchers</span>
          <span className={styles.statValue}>{stats.total_researchers}</span>
        </div>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Companies</span>
          <span className={styles.statValue}>{stats.total_companies}</span>
        </div>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>New Users (30d)</span>
          <span className={styles.statValue}>{stats.new_users_this_month}</span>
        </div>
      </div>

      <div className={styles.statsGrid}>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Total Programs</span>
          <span className={styles.statValue}>{stats.total_programs}</span>
        </div>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Active Programs</span>
          <span className={`${styles.statValue} ${styles.highlight}`}>
            {stats.active_programs}
          </span>
        </div>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Total Reports</span>
          <span className={styles.statValue}>{stats.total_reports}</span>
        </div>
        <div className={styles.statCard}>
          <span className={styles.statLabel}>Reports (30d)</span>
          <span className={styles.statValue}>{stats.reports_this_month}</span>
        </div>
      </div>

      <div className={styles.section}>
        <h2 className={styles.sectionTitle}>Total Bounties Paid</h2>
        <div className={styles.bountyTotal}>
          {formatMoney(stats.total_bounties_paid)}
        </div>
      </div>

      <div className={styles.section}>
        <h2 className={styles.sectionTitle}>Reports by Status</h2>
        <div className={styles.statusGrid}>
          {Object.entries(stats.reports_by_status).map(([status, count]) => (
            <div key={status} className={styles.statusItem}>
              <span className={styles.statusLabel}>
                {REPORT_STATUS_LABELS[status as ReportStatus] ?? status}
              </span>
              <span className={styles.statusCount}>{count}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

Component.displayName = 'AdminStats'
