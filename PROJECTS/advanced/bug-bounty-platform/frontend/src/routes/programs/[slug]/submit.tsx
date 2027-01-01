// ===================
// AngelaMos | 2026
// submit.tsx
//
// Page for sending a vulnerability report to a program
//
// What is typed survives a reload and the end of a session, each program with a
// draft of its own. If the API refuses the report, useSubmitReport shows the
// reason and the draft stays. It stays as well if the answer is lost, and then the
// report can have arrived. Nobody can take back a second one, so the page looks for a
// report with this title in the latest ones of the user. As long as there is none to
// link to, it says where to look.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   usePrograms.ts - useProgram finds the program behind the slug
//   useReports.ts - useSubmitReport sends the report and clears its draft, and
//     useMyReports has the ones that were sent before
//   report.form.store.ts - keeps the draft until it is sent, or until a logout
//   errors.ts, notice.tsx - whether the report can have arrived, and what to do then
//   report-form.tsx, load-error.tsx - the fields, and what is shown without them
//   routers.tsx - loads the page for signed-in users
// ===================

import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMyReports, useProgram, useSubmitReport } from '@/api/hooks'
import type { ProgramDetail } from '@/api/types'
import { ROUTES } from '@/config'
import { mayBeStored } from '@/core/api'
import { LoadError } from '@/core/app/load-error'
import { Notice } from '@/core/app/notice'
import { ReportForm } from '@/core/app/report-form'
import { EMPTY_REPORT, useReportFormStore } from '@/core/lib'
import styles from './submit.module.scss'

function NewReport({ program }: { program: ProgramDetail }): React.ReactElement {
  const navigate = useNavigate()
  const submitReport = useSubmitReport()
  const { data: myReports } = useMyReports()
  const { reports, setReport } = useReportFormStore()
  const draft = reports[program.id] ?? EMPTY_REPORT
  const sentBefore = myReports?.items.find(
    ({ program_id, title }) =>
      program_id === program.id && title === draft.title.trim()
  )

  const handleSubmit = (): void => {
    submitReport.mutate(
      {
        program_id: program.id,
        title: draft.title,
        description: draft.description,
        steps_to_reproduce: draft.stepsToReproduce || undefined,
        impact: draft.impact || undefined,
        severity_submitted: draft.severity,
      },
      { onSuccess: () => navigate(ROUTES.REPORTS.LIST) }
    )
  }

  return (
    <ReportForm
      draft={draft}
      isPending={submitReport.isPending}
      submitLabel="Submit Report"
      pendingLabel="Submitting..."
      onChange={(changes) => setReport(program.id, { ...draft, ...changes })}
      onSubmit={handleSubmit}
      onCancel={() => navigate(ROUTES.PROGRAMS.DETAIL(program.slug))}
    >
      {sentBefore && (
        <Notice>
          You have already sent a report with this title to {program.name}:{' '}
          <Link to={ROUTES.REPORTS.DETAIL(sentBefore.id)}>
            {sentBefore.title}
          </Link>
        </Notice>
      )}
      {!sentBefore && mayBeStored(submitReport.error) && (
        <Notice>
          Your report may have arrived anyway. Look at{' '}
          <Link to={ROUTES.REPORTS.LIST}>My Reports</Link> before you submit it
          again.
        </Notice>
      )}
    </ReportForm>
  )
}

export function Component(): React.ReactElement {
  const { slug } = useParams<{ slug: string }>()
  const { data: program, error, refetch } = useProgram(slug ?? '')

  if (!program) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          {error ? (
            <LoadError subject="program" error={error} onRetry={refetch} />
          ) : (
            <div className={styles.loading}>Loading...</div>
          )}
        </div>
      </div>
    )
  }

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <Link
            to={ROUTES.PROGRAMS.DETAIL(program.slug)}
            className={styles.backLink}
          >
            Back to {program.name}
          </Link>
          <h1 className={styles.title}>Submit Vulnerability Report</h1>
          <p className={styles.subtitle}>
            Report a security vulnerability to {program.name}
          </p>
        </div>

        <div className={styles.card}>
          <NewReport key={program.id} program={program} />
        </div>
      </div>
    </div>
  )
}

Component.displayName = 'SubmitReport'
