// ===================
// AngelaMos | 2026
// index.tsx
//
// Page that lists the programs of the signed-in user
//
// All of them are here, whatever their status is. A new program is a draft,
// which only its owner and admins can see. The edit page changes the status.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   usePrograms.ts - useMyPrograms loads one page of the list
//   program.types.ts - ProgramSummary, one row of the table
//   new.tsx, edit.tsx, programs/[slug]/index.tsx - create, edit and view
//   pagination.tsx - the buttons below the table
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMyPrograms } from '@/api/hooks'
import { type ProgramSummary, STATUS_LABELS } from '@/api/types'
import { PAGINATION, ROUTES } from '@/config'
import { Pagination } from '@/core/app/pagination'
import styles from './programs.module.scss'

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(new Date(dateString))
}

function ProgramRow({
  program,
}: {
  program: ProgramSummary
}): React.ReactElement {
  return (
    <div className={styles.row}>
      <div className={styles.cell}>
        <span className={styles.programName}>{program.name}</span>
        <span className={styles.programSlug}>/{program.slug}</span>
      </div>
      <div className={styles.cell}>
        <span className={styles.status} data-status={program.status}>
          {STATUS_LABELS[program.status]}
        </span>
      </div>
      <div className={styles.cell}>
        <span className={styles.date}>{formatDate(program.created_at)}</span>
      </div>
      <div className={styles.cell}>
        <div className={styles.actions}>
          <Link
            to={ROUTES.PROGRAMS.DETAIL(program.slug)}
            className={styles.actionBtn}
          >
            View
          </Link>
          <Link
            to={ROUTES.COMPANY.EDIT_PROGRAM(program.slug)}
            className={styles.actionBtn}
          >
            Edit
          </Link>
        </div>
      </div>
    </div>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const { data, isLoading, error } = useMyPrograms(page, PAGINATION.DEFAULT_SIZE)

  if (isLoading) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          <div className={styles.loading}>Loading programs...</div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          <div className={styles.error}>Failed to load programs</div>
        </div>
      </div>
    )
  }

  const programs = data?.items ?? []
  const total = data?.total ?? 0

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <div>
            <h1 className={styles.title}>My Programs</h1>
            <p className={styles.subtitle}>Manage your bug bounty programs</p>
          </div>
          <Link to={ROUTES.COMPANY.NEW_PROGRAM} className={styles.createBtn}>
            Create Program
          </Link>
        </div>

        {total === 0 ? (
          <div className={styles.empty}>
            <p>You haven't created any programs yet</p>
            <Link to={ROUTES.COMPANY.NEW_PROGRAM} className={styles.emptyBtn}>
              Create Your First Program
            </Link>
          </div>
        ) : (
          <>
            <div className={styles.table}>
              <div className={styles.tableHeader}>
                <span className={styles.headerCell}>Program</span>
                <span className={styles.headerCell}>Status</span>
                <span className={styles.headerCell}>Created</span>
                <span className={styles.headerCell}>Actions</span>
              </div>
              <div className={styles.tableBody}>
                {programs.map((program) => (
                  <ProgramRow key={program.id} program={program} />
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

Component.displayName = 'CompanyPrograms'
