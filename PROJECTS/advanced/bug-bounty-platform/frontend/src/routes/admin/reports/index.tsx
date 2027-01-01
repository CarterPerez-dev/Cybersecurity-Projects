// ===================
// AngelaMos | 2026
// index.tsx
//
// Admin page that lists all reports and can overrule their triage
//
// An admin can set any status, also one that a triage could not reach from the
// current one. Only what differs from the loaded report is sent. If the answer is
// lost, the next save sends the same fields again, because nobody knows if they are
// stored. The table shows the final severity, or the submitted one until there is a
// final one. Bounties are typed in dollars and sent in cents. What is no amount is
// not sent, and the field says what it takes.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   EditReport - the dialog, with a mutation of its own
//
// Connects to:
//   useAdmin.ts - loads the list page by page and sends the changes
//   changed.fields.ts, money.ts - find what a save has to send, and read the bounty
//   admin.types.ts - AdminReportResponse, one row with program and researcher
//   modal.tsx, field-error.tsx - the frame of the dialog, and a wrong amount
//   load-error.tsx - shown in place of a list that is missing
//   routers.tsx - loads the page for admins
// ===================

import { useState } from 'react'
import { LuPencil } from 'react-icons/lu'
import { useAdminReports, useAdminUpdateReport } from '@/api/hooks'
import {
  type AdminReportResponse,
  REPORT_STATUS_LABELS,
  type ReportStatus,
  SEVERITY_LABELS,
  type Severity,
} from '@/api/types'
import { PAGINATION } from '@/config'
import { FieldError } from '@/core/app/field-error'
import { LoadError } from '@/core/app/load-error'
import { Modal } from '@/core/app/modal'
import {
  changedFields,
  formatMoney,
  MONEY_HINT,
  moneyText,
  parseMoney,
  useKnownFields,
} from '@/core/lib'
import styles from './reports.module.scss'

interface ReportDialogProps {
  report: AdminReportResponse
  onClose: () => void
}

function EditReport({ report, onClose }: ReportDialogProps): React.ReactElement {
  const updateReport = useAdminUpdateReport()
  const { known, forgetUnlessRefused } = useKnownFields(report)
  const [bountyError, setBountyError] = useState<string>()

  const handleUpdate = (formData: FormData): void => {
    const severity = formData.get('severity_final') as Severity | ''
    const bounty = parseMoney(String(formData.get('bounty_amount')))
    setBountyError(bounty === undefined ? MONEY_HINT : undefined)
    if (bounty === undefined) return

    const edited = {
      status: formData.get('status') as ReportStatus,
      severity_final: severity || null,
      bounty_amount: bounty,
    }

    const data = changedFields(edited, known)
    updateReport.mutate(
      { id: report.id, data },
      { onSuccess: onClose, onError: forgetUnlessRefused(data) }
    )
  }

  return (
    <Modal
      title="Override Report"
      submitLabel="Save Override"
      pendingLabel="Saving..."
      isPending={updateReport.isPending}
      onSubmit={handleUpdate}
      onClose={onClose}
    >
      <div className={styles.reportLabel}>
        {report.title}
        <span className={styles.reportSubLabel}>
          {report.program_name} - {report.researcher_email}
        </span>
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editStatus">
          Status
        </label>
        <select
          id="editStatus"
          name="status"
          className={styles.select}
          defaultValue={report.status}
        >
          {Object.entries(REPORT_STATUS_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editSeverity">
          Final Severity
        </label>
        <select
          id="editSeverity"
          name="severity_final"
          className={styles.select}
          defaultValue={report.severity_final ?? ''}
        >
          <option value="">Not set</option>
          {Object.entries(SEVERITY_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editBounty">
          Bounty Amount ($)
        </label>
        <input
          id="editBounty"
          name="bounty_amount"
          type="text"
          inputMode="decimal"
          className={styles.input}
          defaultValue={moneyText(report.bounty_amount)}
          placeholder="0"
          aria-invalid={bountyError !== undefined}
          aria-describedby={bountyError && 'editBountyError'}
        />
        <FieldError id="editBountyError" message={bountyError} />
      </div>
    </Modal>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const [statusFilter, setStatusFilter] = useState<string>('')
  const [severityFilter, setSeverityFilter] = useState<string>('')
  const [edited, setEdited] = useState<AdminReportResponse | null>(null)

  const { data, error, refetch } = useAdminReports({
    page,
    size: PAGINATION.DEFAULT_SIZE,
    status: statusFilter || undefined,
    severity: severityFilter || undefined,
  })

  const toCamelCase = (str: string): string =>
    str.replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase())

  const totalPages = Math.max(
    Math.ceil((data?.total ?? 0) / PAGINATION.DEFAULT_SIZE),
    PAGINATION.DEFAULT_PAGE
  )
  if (data && page > totalPages) setPage(totalPages)

  return (
    <div className={styles.page}>
      <div className={styles.header}>
        <h1 className={styles.title}>Reports</h1>
        <div className={styles.filters}>
          <select
            className={styles.filterSelect}
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All Statuses</option>
            {Object.entries(REPORT_STATUS_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <select
            className={styles.filterSelect}
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All Severities</option>
            {Object.entries(SEVERITY_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className={styles.table}>
        <div className={styles.tableHeader}>
          <div className={styles.tableHeaderCell}>Report</div>
          <div className={styles.tableHeaderCell}>Program</div>
          <div className={styles.tableHeaderCell}>Researcher</div>
          <div className={styles.tableHeaderCell}>Severity</div>
          <div className={styles.tableHeaderCell}>Status</div>
          <div className={styles.tableHeaderCell}>Bounty</div>
          <div className={styles.tableHeaderCell}>Actions</div>
        </div>

        <div className={styles.tableBody}>
          {!data &&
            (error ? (
              <LoadError subject="reports" error={error} onRetry={refetch} />
            ) : (
              <div className={styles.loading}>Loading...</div>
            ))}

          {data?.items.length === 0 && (
            <div className={styles.empty}>No reports found</div>
          )}

          {data?.items.map((report) => (
            <div key={report.id} className={styles.tableRow}>
              <div className={styles.tableCell} data-label="Report">
                <span className={styles.reportTitle}>{report.title}</span>
              </div>
              <div className={styles.tableCell} data-label="Program">
                <span className={styles.programName}>{report.program_name}</span>
              </div>
              <div className={styles.tableCell} data-label="Researcher">
                <div className={styles.researcherInfo}>
                  <span className={styles.researcherName}>
                    {report.researcher_name ?? 'Anonymous'}
                  </span>
                  <span className={styles.researcherEmail}>
                    {report.researcher_email}
                  </span>
                </div>
              </div>
              <div className={styles.tableCell} data-label="Severity">
                <span
                  className={`${styles.severityBadge} ${styles[report.severity_final ?? report.severity_submitted]}`}
                >
                  {
                    SEVERITY_LABELS[
                      report.severity_final ?? report.severity_submitted
                    ]
                  }
                </span>
              </div>
              <div className={styles.tableCell} data-label="Status">
                <span
                  className={`${styles.statusBadge} ${styles[toCamelCase(report.status)]}`}
                >
                  {REPORT_STATUS_LABELS[report.status]}
                </span>
              </div>
              <div className={styles.tableCell} data-label="Bounty">
                <span className={styles.bountyAmount}>
                  {report.bounty_amount === null
                    ? '-'
                    : formatMoney(report.bounty_amount)}
                </span>
              </div>
              <div className={styles.actions}>
                <button
                  type="button"
                  className={styles.actionBtn}
                  onClick={() => setEdited(report)}
                  aria-label="Edit report"
                >
                  <LuPencil />
                </button>
              </div>
            </div>
          ))}
        </div>

        {data && data.total > PAGINATION.DEFAULT_SIZE && (
          <div className={styles.pagination}>
            <span className={styles.paginationInfo}>
              Page {page} of {totalPages} ({data.total} reports)
            </span>
            <div className={styles.paginationBtns}>
              <button
                type="button"
                className={styles.paginationBtn}
                onClick={() => setPage((p) => p - 1)}
                disabled={page <= 1}
              >
                Previous
              </button>
              <button
                type="button"
                className={styles.paginationBtn}
                onClick={() => setPage((p) => p + 1)}
                disabled={page >= totalPages}
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {edited && (
        <EditReport
          key={edited.id}
          report={edited}
          onClose={() => setEdited(null)}
        />
      )}
    </div>
  )
}

Component.displayName = 'AdminReports'
