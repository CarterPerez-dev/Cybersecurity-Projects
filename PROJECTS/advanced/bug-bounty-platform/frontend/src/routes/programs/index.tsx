// ===================
// AngelaMos | 2025
// index.tsx
//
// Page that lists the active public programs
//
// A card shows the start of the description and the response time that the
// company promises. The page asks for 20 programs at a time, and the API
// sends the newest first.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   usePrograms.ts - usePrograms loads one page of the list
//   program.types.ts - ProgramSummary, with an excerpt and no long text
//   pagination.tsx - the buttons below the cards
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { usePrograms } from '@/api/hooks'
import { type ProgramSummary, STATUS_LABELS } from '@/api/types'
import { PAGINATION, ROUTES } from '@/config'
import { Pagination } from '@/core/app/pagination'
import styles from './programs.module.scss'

function ProgramCard({
  program,
}: {
  program: ProgramSummary
}): React.ReactElement {
  return (
    <Link to={ROUTES.PROGRAMS.DETAIL(program.slug)} className={styles.card}>
      <div className={styles.cardHeader}>
        <h3 className={styles.cardTitle}>{program.name}</h3>
        <span className={styles.status} data-status={program.status}>
          {STATUS_LABELS[program.status]}
        </span>
      </div>
      <p className={styles.cardDescription}>
        {program.excerpt ?? 'No description provided'}
      </p>
      <div className={styles.cardFooter}>
        <span className={styles.sla}>
          Response SLA: {program.response_sla_hours}h
        </span>
      </div>
    </Link>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const { data, isLoading, error } = usePrograms(page, PAGINATION.DEFAULT_SIZE)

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
          <h1 className={styles.title}>Bug Bounty Programs</h1>
          <p className={styles.subtitle}>
            {total} active program{total !== 1 ? 's' : ''} available
          </p>
        </div>

        {total === 0 ? (
          <div className={styles.empty}>
            <p>No programs available yet</p>
          </div>
        ) : (
          <>
            <div className={styles.grid}>
              {programs.map((program) => (
                <ProgramCard key={program.id} program={program} />
              ))}
            </div>

            <Pagination page={page} total={total} onChange={setPage} />
          </>
        )}
      </div>
    </div>
  )
}

Component.displayName = 'Programs'
