// ===================
// © AngelaMos | 2026
// pagination.tsx
//
// Buttons that lead through the pages of a list
//
// They are only shown if there is more than one page. A reader on a later page
// keeps them even if the list has become shorter, because they are the way back.
// The labels can be changed, because the comments run from new to old.
//
// Key components:
//   Pagination - takes the page, the total and the size, and calls onChange
//
// Connects to:
//   config.ts - PAGINATION, the first page and the usual size
//   comments.tsx - calls the buttons Newer and Older
//   programs/index.tsx, company/programs/index.tsx - show it below the programs
//   reports/index.tsx, inbox/index.tsx - show it below the reports
// ===================

import { PAGINATION } from '@/config'
import styles from './pagination.module.scss'

interface PaginationProps {
  page: number
  total: number
  size?: number
  previous?: string
  next?: string
  onChange: (page: number) => void
}

export function Pagination({
  page,
  total,
  size = PAGINATION.DEFAULT_SIZE,
  previous = 'Previous',
  next = 'Next',
  onChange,
}: PaginationProps): React.ReactElement | null {
  const totalPages = Math.ceil(total / size)

  if (totalPages <= 1 && page === PAGINATION.DEFAULT_PAGE) return null

  return (
    <div className={styles.pagination}>
      <button
        type="button"
        onClick={() => onChange(page - 1)}
        disabled={page <= PAGINATION.DEFAULT_PAGE}
        className={styles.pageButton}
      >
        {previous}
      </button>
      <span className={styles.pageInfo}>
        Page {page} of {totalPages}
      </span>
      <button
        type="button"
        onClick={() => onChange(page + 1)}
        disabled={page >= totalPages}
        className={styles.pageButton}
      >
        {next}
      </button>
    </div>
  )
}
