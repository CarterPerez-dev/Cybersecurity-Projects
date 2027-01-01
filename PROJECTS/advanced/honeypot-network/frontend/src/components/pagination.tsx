// ===================
// ©AngelaMos | 2026
// pagination.tsx
//
// Buttons PREV and NEXT for a table, and the numbers of the rows it shows
//
// offset, limit and total are numbers of rows. onChange gets the offset of the
// part that was asked for. The page keeps it and loads the rows.
//
// Connects to:
//   pages - every table there has it below
// ===================

import styles from './pagination.module.scss'

interface PaginationProps {
  offset: number
  limit: number
  total: number
  onChange: (offset: number) => void
}

export function Pagination({ offset, limit, total, onChange }: PaginationProps) {
  const first = Math.min(offset + 1, total)
  const last = Math.min(offset + limit, total)

  return (
    <div className={styles.pagination}>
      <button
        type="button"
        className={styles.button}
        disabled={offset === 0}
        onClick={() => onChange(Math.max(0, offset - limit))}
      >
        PREV
      </button>
      <span className={styles.info}>
        {first}&ndash;{last} OF {total}
      </span>
      <button
        type="button"
        className={styles.button}
        disabled={offset + limit >= total}
        onClick={() => onChange(offset + limit)}
      >
        NEXT
      </button>
    </div>
  )
}
