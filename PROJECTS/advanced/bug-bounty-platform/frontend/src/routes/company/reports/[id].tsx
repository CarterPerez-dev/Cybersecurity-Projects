// ===================
// AngelaMos | 2026
// [id].tsx
//
// Page on which a company reads, discusses and triages a report
//
// The menu has the current status and what can follow it. The form holds only what
// was changed and shows the values of the report for the rest. An admin can set a
// severity, a bounty or a status while somebody edits the same field. Once the
// report is loaded again, the form shows and keeps that one, and says so. That
// happens when the page is opened or comes into view again, and after each change
// that is sent from it, also one that fails. Until then the last one to save wins.
//
// What is typed while the form is being sent stays. Only a status that cannot
// follow the one that was sent gives way to it, and the form says that too.
// Bounties are typed in dollars and sent in cents, and nothing is sent as long as a
// field cannot be read. A report that has been loaded stays on the page if it
// cannot be loaded again, and so do the form and the comment that somebody writes.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   ReportContent, ReportInfo - what the researcher sent, and what was decided
//   TriagePanel - the form for the decision, with the original of a duplicate
//
// Connects to:
//   useReports.ts - useReport loads the report, useTriageReport saves
//   report.types.ts - NEXT_REPORT_STATUSES, the steps of the workflow
//   money.ts - reads the bounty
//   edits.ts, changed.fields.ts - what the form shows, and what is sent
//   comments.tsx - the comments, here with internal notes
//   field-error.tsx, overtaken.tsx - a wrong field, and one that others changed
//   load-error.tsx - says what is wrong with a report
//   routers.tsx - loads the page for signed-in users
// ===================

import { useId, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useReport, useTriageReport } from '@/api/hooks'
import {
  NEXT_REPORT_STATUSES,
  REPORT_STATUS_LABELS,
  type ReportDetail,
  ReportStatus,
  SEVERITY_LABELS,
  type Severity,
} from '@/api/types'
import { REPORT_CONSTRAINTS, ROUTES } from '@/config'
import { Comments } from '@/core/app/comments'
import { FieldError } from '@/core/app/field-error'
import { LoadError } from '@/core/app/load-error'
import { OvertakenFields } from '@/core/app/overtaken'
import {
  changedFields,
  type Edits,
  fieldsOf,
  formatMoney,
  MONEY_HINT,
  moneyText,
  parseMoney,
  useEdits,
} from '@/core/lib'
import styles from './triage.module.scss'

const REPORT_ID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/i
const REPORT_ID_HINT = 'Enter the address or the ID of the original report'

function parseReportId(text: string): string | null | undefined {
  if (text.trim() === '') return null
  return REPORT_ID.exec(text)?.[0].toLowerCase()
}

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(new Date(dateString))
}

function ReportContent({ report }: { report: ReportDetail }): React.ReactElement {
  return (
    <div className={styles.content}>
      <section className={styles.section}>
        <h2 className={styles.sectionTitle}>Description</h2>
        <div className={styles.prose}>{report.description}</div>
      </section>

      {report.steps_to_reproduce && (
        <section className={styles.section}>
          <h2 className={styles.sectionTitle}>Steps to Reproduce</h2>
          <div className={styles.prose}>{report.steps_to_reproduce}</div>
        </section>
      )}

      {report.impact && (
        <section className={styles.section}>
          <h2 className={styles.sectionTitle}>Impact</h2>
          <div className={styles.prose}>{report.impact}</div>
        </section>
      )}

      <section className={styles.section}>
        <Comments key={report.id} report={report} canWriteNotes />
      </section>
    </div>
  )
}

interface TriageTexts {
  status: ReportStatus
  original: string
  severity: Severity | ''
  cvss: string
  cwe: string
  bounty: string
}

const LABELS: Record<keyof TriageTexts, string> = {
  status: 'Status',
  original: 'Duplicate Of',
  severity: 'Final Severity',
  cvss: 'CVSS Score',
  cwe: 'CWE ID',
  bounty: 'Bounty Amount ($)',
}

function toTexts(report: ReportDetail): TriageTexts {
  return {
    status: report.status,
    original: report.duplicate_of_id ?? '',
    severity: report.severity_final ?? '',
    cvss: report.cvss_score?.toString() ?? '',
    cwe: report.cwe_id ?? '',
    bounty: moneyText(report.bounty_amount),
  }
}

function TriagePanel({
  report,
  loadedAt,
}: {
  report: ReportDetail
  loadedAt: number
}): React.ReactElement {
  const id = useId()
  const triageReport = useTriageReport()
  const [edits, setEdits] = useState<Edits<TriageTexts>>({})
  const [hasTriedToSave, setHasTriedToSave] = useState(false)

  const statusOptions: ReportStatus[] = [
    report.status,
    ...NEXT_REPORT_STATUSES[report.status],
  ]
  const { values, overtaken, edit, send } = useEdits({
    saved: toTexts(report),
    loadedAt,
    edits,
    changeEdits: setEdits,
    checks: { status: (status) => statusOptions.includes(status) },
  })
  const replaced = fieldsOf(overtaken)

  const isDuplicate =
    values.status === ReportStatus.DUPLICATE || report.duplicate_of_id !== null
  const original = isDuplicate ? parseReportId(values.original) : null
  const originalError =
    hasTriedToSave && original === undefined ? REPORT_ID_HINT : undefined

  const bounty = parseMoney(values.bounty)
  const bountyError =
    hasTriedToSave && bounty === undefined ? MONEY_HINT : undefined

  const handleTriage = async (e: React.FormEvent): Promise<void> => {
    e.preventDefault()
    setHasTriedToSave(true)
    if (original === undefined || bounty === undefined) return

    const edited = {
      status: values.status,
      duplicate_of_id: original,
      severity_final: values.severity || null,
      cvss_score: values.cvss ? parseFloat(values.cvss) : null,
      cwe_id: values.cwe.trim() || null,
      bounty_amount: bounty,
    }
    const data = changedFields(edited, report)
    const answer = triageReport.mutateAsync({ id: report.id, data })
    const isSaved = await send(toTexts({ ...report, ...data }), answer, replaced)
    if (isSaved) setHasTriedToSave(false)
  }

  return (
    <form onSubmit={handleTriage} className={styles.triageCard}>
      <h3 className={styles.triageTitle}>Triage</h3>

      <label className={styles.triageField}>
        <span className={styles.triageLabel}>{LABELS.status}</span>
        <select
          value={values.status}
          onChange={(e) => edit({ status: e.target.value as ReportStatus })}
          className={styles.triageSelect}
        >
          {statusOptions.map((s) => (
            <option key={s} value={s}>
              {REPORT_STATUS_LABELS[s]}
            </option>
          ))}
        </select>
      </label>

      {isDuplicate && (
        <div className={styles.triageField}>
          <label htmlFor={`${id}original`} className={styles.triageLabel}>
            {LABELS.original}
          </label>
          <input
            id={`${id}original`}
            type="text"
            value={values.original}
            onChange={(e) => edit({ original: e.target.value })}
            className={styles.triageInput}
            placeholder="Address or ID of the original"
            aria-invalid={originalError !== undefined}
            aria-describedby={originalError && `${id}original-error`}
          />
          <FieldError id={`${id}original-error`} message={originalError} />
        </div>
      )}

      <label className={styles.triageField}>
        <span className={styles.triageLabel}>{LABELS.severity}</span>
        <select
          value={values.severity}
          onChange={(e) => edit({ severity: e.target.value as Severity })}
          className={styles.triageSelect}
        >
          <option value="">Select severity...</option>
          {Object.entries(SEVERITY_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </label>

      <label className={styles.triageField}>
        <span className={styles.triageLabel}>{LABELS.cvss}</span>
        <input
          type="number"
          value={values.cvss}
          onChange={(e) => edit({ cvss: e.target.value })}
          className={styles.triageInput}
          placeholder="0.0 - 10.0"
          min={0}
          max={10}
          step={0.1}
        />
      </label>

      <label className={styles.triageField}>
        <span className={styles.triageLabel}>{LABELS.cwe}</span>
        <input
          type="text"
          value={values.cwe}
          onChange={(e) => edit({ cwe: e.target.value })}
          className={styles.triageInput}
          placeholder="CWE-79"
          maxLength={REPORT_CONSTRAINTS.CWE_ID_MAX_LENGTH}
        />
      </label>

      <div className={styles.triageField}>
        <label htmlFor={`${id}bounty`} className={styles.triageLabel}>
          {LABELS.bounty}
        </label>
        <input
          id={`${id}bounty`}
          type="text"
          inputMode="decimal"
          value={values.bounty}
          onChange={(e) => edit({ bounty: e.target.value })}
          className={styles.triageInput}
          placeholder="0"
          aria-invalid={bountyError !== undefined}
          aria-describedby={bountyError && `${id}bounty-error`}
        />
        <FieldError id={`${id}bounty-error`} message={bountyError} />
      </div>

      <OvertakenFields labels={replaced.map((field) => LABELS[field])} />

      <button
        type="submit"
        className={styles.triageBtn}
        disabled={triageReport.isPending}
      >
        {triageReport.isPending ? 'Saving...' : 'Update Triage'}
      </button>
    </form>
  )
}

function ReportInfo({ report }: { report: ReportDetail }): React.ReactElement {
  return (
    <div className={styles.infoCard}>
      <h3 className={styles.infoTitle}>Report Info</h3>

      <div className={styles.infoRow}>
        <span className={styles.infoLabel}>Current Status</span>
        <span className={styles.status} data-status={report.status}>
          {REPORT_STATUS_LABELS[report.status]}
        </span>
      </div>

      {report.duplicate_of_id && (
        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Duplicate Of</span>
          <Link
            to={ROUTES.COMPANY.REPORT(report.duplicate_of_id)}
            className={styles.originalLink}
          >
            Original report
          </Link>
        </div>
      )}

      <div className={styles.infoRow}>
        <span className={styles.infoLabel}>Submitted Severity</span>
        <span
          className={styles.severity}
          data-severity={report.severity_submitted}
        >
          {SEVERITY_LABELS[report.severity_submitted]}
        </span>
      </div>

      {report.severity_final && (
        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Final Severity</span>
          <span className={styles.severity} data-severity={report.severity_final}>
            {SEVERITY_LABELS[report.severity_final]}
          </span>
        </div>
      )}

      {report.bounty_amount !== null && (
        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Bounty</span>
          <span className={styles.bounty}>
            {formatMoney(report.bounty_amount)}
          </span>
        </div>
      )}

      <div className={styles.infoRow}>
        <span className={styles.infoLabel}>Submitted</span>
        <span className={styles.infoValue}>{formatDate(report.created_at)}</span>
      </div>

      {report.triaged_at && (
        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Triaged</span>
          <span className={styles.infoValue}>
            {formatDate(report.triaged_at)}
          </span>
        </div>
      )}
    </div>
  )
}

export function Component(): React.ReactElement {
  const { id } = useParams<{ id: string }>()
  const {
    data: report,
    dataUpdatedAt: loadedAt,
    error,
    refetch,
  } = useReport(id ?? '')

  if (!report) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          {error ? (
            <LoadError subject="report" error={error} onRetry={refetch} />
          ) : (
            <div className={styles.loading}>Loading report...</div>
          )}
        </div>
      </div>
    )
  }

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <Link to={ROUTES.COMPANY.INBOX} className={styles.backLink}>
            Back to Inbox
          </Link>
          <h1 className={styles.title}>{report.title}</h1>
        </div>

        <div className={styles.layout}>
          <ReportContent report={report} />
          <aside className={styles.sidebar}>
            <TriagePanel key={report.id} report={report} loadedAt={loadedAt} />
            <ReportInfo report={report} />
          </aside>
        </div>
      </div>
    </div>
  )
}

Component.displayName = 'TriageReport'
