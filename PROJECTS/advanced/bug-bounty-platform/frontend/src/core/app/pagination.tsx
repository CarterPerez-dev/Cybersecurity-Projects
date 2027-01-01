// ===================
// © AngelaMos | 2026
// pagination.tsx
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
