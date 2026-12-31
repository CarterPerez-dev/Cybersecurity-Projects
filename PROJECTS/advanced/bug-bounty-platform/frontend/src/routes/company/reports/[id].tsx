// ===================
// AngelaMos | 2026
// [id].tsx
//
// Page on which a company reads, discusses and triages a report
//
// The menu has the current status and what can follow it. Only what was changed
// is sent, so a severity that an admin has set in the meantime stays. Bounties
// are typed in dollars and sent in cents.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   useReports.ts - useReport loads the report, useTriageReport saves
//   report.types.ts - NEXT_REPORT_STATUSES, the steps of the workflow
//   changed.fields.ts - finds the fields that were edited
//   comments.tsx - the comments, here with internal notes
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useReport, useTriageReport } from '@/api/hooks'
import {
  NEXT_REPORT_STATUSES,
  REPORT_STATUS_LABELS,
  type Report,
  type ReportDetail,
  type ReportStatus,
  SEVERITY_LABELS,
  type Severity,
  Severity as SeverityEnum,
} from '@/api/types'
import { ROUTES } from '@/config'
import { Comments } from '@/core/app/comments'
import { changedFields } from '@/core/lib'
import styles from './triage.module.scss'

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(new Date(dateString))
}

function formatCurrency(cents: number): string {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 0,
    maximumFractionDigits: 0,
  }).format(cents / 100)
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

function TriagePanel({ report }: { report: ReportDetail }): React.ReactElement {
  const triageReport = useTriageReport()
  const [saved, setSaved] = useState<Report>(report)
  const [status, setStatus] = useState<ReportStatus>(report.status)
  const [severity, setSeverity] = useState<Severity | ''>(
    report.severity_final ?? ''
  )
  const [cvss, setCvss] = useState<string>(report.cvss_score?.toString() ?? '')
  const [cwe, setCwe] = useState(report.cwe_id ?? '')
  const [bounty, setBounty] = useState<string>(
    report.bounty_amount !== null ? (report.bounty_amount / 100).toString() : ''
  )

  const handleTriage = (): void => {
    const edited = {
      status,
      severity_final: severity || null,
      cvss_score: cvss ? parseFloat(cvss) : null,
      cwe_id: cwe.trim() || null,
      bounty_amount: bounty ? Math.round(parseFloat(bounty) * 100) : null,
    }
    triageReport.mutate(
      { id: report.id, data: changedFields(edited, saved) },
      { onSuccess: setSaved }
    )
  }

  const statusOptions: ReportStatus[] = [
    report.status,
    ...NEXT_REPORT_STATUSES[report.status],
  ]

  const severityOptions: Severity[] = [
    SeverityEnum.CRITICAL,
    SeverityEnum.HIGH,
    SeverityEnum.MEDIUM,
    SeverityEnum.LOW,
    SeverityEnum.INFORMATIONAL,
  ]

  return (
    <aside className={styles.sidebar}>
      <div className={styles.triageCard}>
        <h3 className={styles.triageTitle}>Triage</h3>

        <label className={styles.triageField}>
          <span className={styles.triageLabel}>Status</span>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value as ReportStatus)}
            className={styles.triageSelect}
          >
            {statusOptions.map((s) => (
              <option key={s} value={s}>
                {REPORT_STATUS_LABELS[s]}
              </option>
            ))}
          </select>
        </label>

        <label className={styles.triageField}>
          <span className={styles.triageLabel}>Final Severity</span>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity)}
            className={styles.triageSelect}
          >
            <option value="">Select severity...</option>
            {severityOptions.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABELS[s]}
              </option>
            ))}
          </select>
        </label>

        <label className={styles.triageField}>
          <span className={styles.triageLabel}>CVSS Score</span>
          <input
            type="number"
            value={cvss}
            onChange={(e) => setCvss(e.target.value)}
            className={styles.triageInput}
            placeholder="0.0 - 10.0"
            min={0}
            max={10}
            step={0.1}
          />
        </label>

        <label className={styles.triageField}>
          <span className={styles.triageLabel}>CWE ID</span>
          <input
            type="text"
            value={cwe}
            onChange={(e) => setCwe(e.target.value)}
            className={styles.triageInput}
            placeholder="CWE-79"
          />
        </label>

        <label className={styles.triageField}>
          <span className={styles.triageLabel}>Bounty Amount ($)</span>
          <input
            type="number"
            value={bounty}
            onChange={(e) => setBounty(e.target.value)}
            className={styles.triageInput}
            placeholder="0"
            min={0}
            step={1}
          />
        </label>

        <button
          type="button"
          onClick={handleTriage}
          className={styles.triageBtn}
          disabled={triageReport.isPending}
        >
          {triageReport.isPending ? 'Saving...' : 'Update Triage'}
        </button>
      </div>

      <div className={styles.infoCard}>
        <h3 className={styles.infoTitle}>Report Info</h3>

        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Current Status</span>
          <span className={styles.status} data-status={report.status}>
            {REPORT_STATUS_LABELS[report.status]}
          </span>
        </div>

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
            <span
              className={styles.severity}
              data-severity={report.severity_final}
            >
              {SEVERITY_LABELS[report.severity_final]}
            </span>
          </div>
        )}

        {report.bounty_amount !== null && (
          <div className={styles.infoRow}>
            <span className={styles.infoLabel}>Bounty</span>
            <span className={styles.bounty}>
              {formatCurrency(report.bounty_amount)}
            </span>
          </div>
        )}

        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Submitted</span>
          <span className={styles.infoValue}>
            {formatDate(report.created_at)}
          </span>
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
    </aside>
  )
}

export function Component(): React.ReactElement {
  const { id } = useParams<{ id: string }>()
  const { data: report, isLoading, error } = useReport(id ?? '')

  if (isLoading) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          <div className={styles.loading}>Loading report...</div>
        </div>
      </div>
    )
  }

  if (error || !report) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          <div className={styles.error}>Report not found</div>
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
          <TriagePanel key={report.status} report={report} />
        </div>
      </div>
    </div>
  )
}

Component.displayName = 'TriageReport'
