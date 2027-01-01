// ===================
// AngelaMos | 2026
// index.tsx
//
// Page on which a researcher reads, edits and discusses a report
//
// The researcher can edit the text until the company has decided. The edits are in
// the store, and the form is open as long as the report has some there, so it is
// still open after a reload or a login. They are only what was changed here. The
// same researcher can save a text from another browser in the meantime. As soon as
// the page has loaded it, it is shown and stays, and the one that was typed here
// waits next to it, also after a save. An overtaken severity does not wait. A
// report that has been loaded stays on the page if it cannot be loaded again, and
// so does a comment in its form.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   ReportText, EditReport - the texts, or the form in their place
//   Sidebar - the details of the triage
//
// Connects to:
//   useReports.ts - useReport loads the report, useUpdateReport saves an edit
//   report.form.store.ts - keeps the edits
//   edits.ts, changed.fields.ts - what the form shows, and what is sent
//   auth.store.ts - useUser, to know if the reader has written the report
//   report-form.tsx, comments.tsx - the form, and the comments below the report
//   load-error.tsx - says why there is nothing to show
//   reports/index.tsx - the list that links here, and that the back link opens
//   routers.tsx - loads the page for signed-in users
// ===================

import { Link, useParams } from 'react-router-dom'
import { useReport, useUpdateReport } from '@/api/hooks'
import {
  isOpenStatus,
  REPORT_STATUS_LABELS,
  type ReportDetail,
  type ReportUpdate,
  SEVERITY_LABELS,
} from '@/api/types'
import { ROUTES } from '@/config'
import { Comments } from '@/core/app/comments'
import { LoadError } from '@/core/app/load-error'
import { ReportForm } from '@/core/app/report-form'
import {
  changedFields,
  type Edits,
  formatMoney,
  type ReportDraft,
  useEdits,
  useReportFormStore,
  useUser,
} from '@/core/lib'
import styles from './detail.module.scss'

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(new Date(dateString))
}

function toDraft(report: ReportDetail): ReportDraft {
  return {
    title: report.title,
    description: report.description,
    stepsToReproduce: report.steps_to_reproduce ?? '',
    impact: report.impact ?? '',
    severity: report.severity_submitted,
  }
}

function toUpdate(draft: ReportDraft): ReportUpdate {
  return {
    title: draft.title.trim(),
    description: draft.description.trim(),
    steps_to_reproduce: draft.stepsToReproduce.trim() || null,
    impact: draft.impact.trim() || null,
    severity_submitted: draft.severity,
  }
}

function ReportText({ report }: { report: ReportDetail }): React.ReactElement {
  return (
    <>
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
    </>
  )
}

function EditReport({
  report,
  loadedAt,
  edits,
}: {
  report: ReportDetail
  loadedAt: number
  edits: Edits<ReportDraft>
}): React.ReactElement {
  const updateReport = useUpdateReport()
  const { setEdits, changeEdits, closeIfSaved } = useReportFormStore()

  const saved = toDraft(report)
  const { values, unsaved, overtaken, edit, send } = useEdits({
    saved,
    loadedAt,
    edits,
    changeEdits: (change) => changeEdits(report.id, change),
  })

  const handleSave = async (): Promise<void> => {
    const data = changedFields(toUpdate(values), toUpdate(saved))
    const stored = toDraft({ ...report, ...data })
    const answer = updateReport.mutateAsync({ id: report.id, data })
    if (await send(stored, answer, ['severity'])) closeIfSaved(report.id)
  }

  const handleCancel = (): void => {
    if (unsaved.length === 0 || confirm('Discard your changes to this report?')) {
      setEdits(report.id, undefined)
    }
  }

  return (
    <section className={styles.section}>
      <h2 className={styles.sectionTitle}>Edit Report</h2>
      <ReportForm
        draft={values}
        overtaken={overtaken}
        isPending={updateReport.isPending}
        submitLabel="Save Changes"
        pendingLabel="Saving..."
        onChange={edit}
        onSubmit={handleSave}
        onCancel={handleCancel}
      />
    </section>
  )
}

function Sidebar({ report }: { report: ReportDetail }): React.ReactElement {
  return (
    <aside className={styles.sidebar}>
      <div className={styles.infoCard}>
        <h3 className={styles.infoTitle}>Report Details</h3>

        <div className={styles.infoRow}>
          <span className={styles.infoLabel}>Status</span>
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

        {report.cvss_score !== null && (
          <div className={styles.infoRow}>
            <span className={styles.infoLabel}>CVSS Score</span>
            <span className={styles.infoValue}>{report.cvss_score}</span>
          </div>
        )}

        {report.cwe_id && (
          <div className={styles.infoRow}>
            <span className={styles.infoLabel}>CWE</span>
            <span className={styles.infoValue}>{report.cwe_id}</span>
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

        {report.resolved_at && (
          <div className={styles.infoRow}>
            <span className={styles.infoLabel}>Resolved</span>
            <span className={styles.infoValue}>
              {formatDate(report.resolved_at)}
            </span>
          </div>
        )}

        {report.disclosed_at && (
          <div className={styles.infoRow}>
            <span className={styles.infoLabel}>Disclosed</span>
            <span className={styles.infoValue}>
              {formatDate(report.disclosed_at)}
            </span>
          </div>
        )}
      </div>
    </aside>
  )
}

export function Component(): React.ReactElement {
  const { id } = useParams<{ id: string }>()
  const user = useUser()
  const {
    data: report,
    dataUpdatedAt: loadedAt,
    error,
    refetch,
  } = useReport(id ?? '')
  const { edits: allEdits, setEdits } = useReportFormStore()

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

  const edits = allEdits[report.id]
  const canEdit = report.researcher_id === user?.id && isOpenStatus(report.status)

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <Link to={ROUTES.REPORTS.LIST} className={styles.backLink}>
            Back to My Reports
          </Link>
          <div className={styles.titleRow}>
            <h1 className={styles.title}>{report.title}</h1>
            {canEdit && !edits && (
              <button
                type="button"
                onClick={() => setEdits(report.id, {})}
                className={styles.editBtn}
              >
                Edit Report
              </button>
            )}
          </div>
        </div>

        <div className={styles.layout}>
          <div className={styles.content}>
            {edits ? (
              <EditReport
                key={report.id}
                report={report}
                loadedAt={loadedAt}
                edits={edits}
              />
            ) : (
              <ReportText report={report} />
            )}
            <section className={styles.section}>
              <Comments key={report.id} report={report} />
            </section>
          </div>
          <Sidebar report={report} />
        </div>
      </div>
    </div>
  )
}

Component.displayName = 'ReportDetail'
