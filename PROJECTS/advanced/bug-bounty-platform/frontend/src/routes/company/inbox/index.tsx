// ===================
// AngelaMos | 2026
// index.tsx
//
// Inbox with the reports to all programs of the signed-in user
//
// Every account can own programs, so the page is open to all signed-in users.
// The API sends the newest reports first. The severity in the table is the one
// that the researcher chose, also after a triage has set another one.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   useReports.ts - useInbox loads one page of the list
//   report.types.ts - ReportSummary, one row of the table
//   company/reports/[id].tsx - the triage page, opened by a click on a row
//   pagination.tsx - the buttons below the table
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useInbox } from '@/api/hooks'
import {
  REPORT_STATUS_LABELS,
  type ReportSummary,
  SEVERITY_LABELS,
} from '@/api/types'
import { PAGINATION, ROUTES } from '@/config'
import { Pagination } from '@/core/app/pagination'
import styles from './inbox.module.scss'

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(new Date(dateString))
}

function ReportRow({ report }: { report: ReportSummary }): React.ReactElement {
  return (
    <Link to={ROUTES.COMPANY.REPORT(report.id)} className={styles.row}>
      <div className={styles.cell}>
        <span className={styles.reportTitle}>{report.title}</span>
      </div>
      <div className={styles.cell}>
        <span className={styles.status} data-status={report.status}>
          {REPORT_STATUS_LABELS[report.status]}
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
        <span className={styles.date}>{formatDate(report.created_at)}</span>
      </div>
    </Link>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const { data, isLoading, error } = useInbox(page, PAGINATION.DEFAULT_SIZE)

  if (isLoading) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          <div className={styles.loading}>Loading inbox...</div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          <div className={styles.error}>Failed to load inbox</div>
        </div>
      </div>
    )
  }

  const reports = data?.items ?? []
  const total = data?.total ?? 0

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <div>
            <h1 className={styles.title}>Inbox</h1>
            <p className={styles.subtitle}>
              Review and triage incoming vulnerability reports
            </p>
          </div>
          <div className={styles.stats}>
            <span className={styles.statValue}>{total}</span>
            <span className={styles.statLabel}>total reports</span>
          </div>
        </div>

        {total === 0 ? (
          <div className={styles.empty}>
            <p>No reports in your inbox</p>
            <span className={styles.emptyHint}>
              Reports will appear here when researchers submit vulnerabilities to
              your programs
            </span>
          </div>
        ) : (
          <>
            <div className={styles.table}>
              <div className={styles.tableHeader}>
                <span className={styles.headerCell}>Report</span>
                <span className={styles.headerCell}>Status</span>
                <span className={styles.headerCell}>Severity</span>
                <span className={styles.headerCell}>Submitted</span>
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

Component.displayName = 'CompanyInbox'
