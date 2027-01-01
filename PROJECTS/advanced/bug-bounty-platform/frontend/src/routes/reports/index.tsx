// ===================
// AngelaMos | 2026
// index.tsx
//
// Page that lists the reports of the signed-in user, with their numbers
//
// The API sends the newest report first. The severity in the table is the one
// that the researcher chose, also after a triage has set another one. The numbers
// and the list are loaded on their own, so one of them can fail without the
// other.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   StatsCard, ReportRow - the numbers above the table, and one row of it
//
// Connects to:
//   useReports.ts - useMyReports loads the list, useReportStats the numbers
//   money.ts - formatMoney, for the bounties
//   reports/[id]/index.tsx - opens when a row is clicked
//   pagination.tsx, load-error.tsx - the buttons, and what could not be loaded
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMyReports, useReportStats } from '@/api/hooks'
import {
  REPORT_STATUS_LABELS,
  type ReportSummary,
  SEVERITY_LABELS,
} from '@/api/types'
import { PAGINATION, ROUTES } from '@/config'
import { LoadError } from '@/core/app/load-error'
import { Pagination } from '@/core/app/pagination'
import { formatMoney } from '@/core/lib'
import styles from './reports.module.scss'

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(new Date(dateString))
}

function StatsCard(): React.ReactElement {
  const { data: stats, error, refetch } = useReportStats()

  if (!stats) {
    return (
      <div className={styles.statsCard}>
        <div className={styles.statsMissing}>
          {error ? (
            <LoadError subject="stats" error={error} onRetry={refetch} />
          ) : (
            'Loading stats...'
          )}
        </div>
      </div>
    )
  }

  return (
    <div className={styles.statsCard}>
      <div className={styles.stat}>
        <span className={styles.statValue}>{stats.total_reports}</span>
        <span className={styles.statLabel}>Total Reports</span>
      </div>
      <div className={styles.stat}>
        <span className={styles.statValue}>{stats.accepted_reports}</span>
        <span className={styles.statLabel}>Accepted</span>
      </div>
      <div className={styles.stat}>
        <span className={styles.statValue}>
          {formatMoney(stats.total_earned)}
        </span>
        <span className={styles.statLabel}>Earned</span>
      </div>
      <div className={styles.stat}>
        <span className={styles.statValue}>{stats.reputation_score}</span>
        <span className={styles.statLabel}>Reputation</span>
      </div>
    </div>
  )
}

function ReportRow({ report }: { report: ReportSummary }): React.ReactElement {
  return (
    <Link to={ROUTES.REPORTS.DETAIL(report.id)} className={styles.row}>
      <div className={styles.cell}>
        <span className={styles.reportTitle}>{report.title}</span>
        <span className={styles.reportDate}>
          Submitted {formatDate(report.created_at)}
        </span>
      </div>
      <div className={styles.cell}>
        <span
          className={styles.severity}
          data-severity={report.severity_submitted}
        >
          {SEVERITY_LABELS[report.severity_submitted]}
        </span>
      </div>
      <div className={styles.cell}>
        <span className={styles.status} data-status={report.status}>
          {REPORT_STATUS_LABELS[report.status]}
        </span>
      </div>
      <div className={styles.cell}>
        {report.bounty_amount === null ? (
          <span className={styles.noBounty}>-</span>
        ) : (
          <span className={styles.bounty}>
            {formatMoney(report.bounty_amount)}
          </span>
        )}
      </div>
    </Link>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const { data, error, refetch } = useMyReports(page, PAGINATION.DEFAULT_SIZE)

  if (!data) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          {error ? (
            <LoadError subject="reports" error={error} onRetry={refetch} />
          ) : (
            <div className={styles.loading}>Loading reports...</div>
          )}
        </div>
      </div>
    )
  }

  const { items: reports, total } = data

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <h1 className={styles.title}>My Reports</h1>
          <p className={styles.subtitle}>
            Track your submitted vulnerability reports
          </p>
        </div>

        <StatsCard />

        {total === 0 ? (
          <div className={styles.empty}>
            <p>No reports submitted yet</p>
            <Link to={ROUTES.PROGRAMS.LIST} className={styles.browseLink}>
              Browse Programs
            </Link>
          </div>
        ) : (
          <>
            <div className={styles.table}>
              <div className={styles.tableHeader}>
                <span className={styles.headerCell}>Report</span>
                <span className={styles.headerCell}>Severity</span>
                <span className={styles.headerCell}>Status</span>
                <span className={styles.headerCell}>Bounty</span>
              </div>
              <div className={styles.tableBody}>
                {reports.map((report) => (
                  <ReportRow key={report.id} report={report} />
                ))}
              </div>
            </div>

            <Pagination page={page} total={total} onChange={setPage} />
          </>
        )}
      </div>
    </div>
  )
}

Component.displayName = 'MyReports'
