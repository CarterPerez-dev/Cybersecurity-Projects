// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Line with a label on the left and a value on the right
//
// A dashed line fills the space between them. The value is the children, so it
// can be a Pill as well as text.
//
// Key components:
//   DataRow - Takes the label, and mono, emphasize or alarm for the look
//
// Connects to:
//   result.tsx, index.tsx (manage) - list the details of a token
// ===================

import type { PropsWithChildren, ReactNode } from 'react'
import styles from './DataRow.module.scss'

type DataRowProps = PropsWithChildren<{
  label: ReactNode
  mono?: boolean
  emphasize?: boolean
  alarm?: boolean
}>

export function DataRow({
  label,
  children,
  mono = false,
  emphasize = false,
  alarm = false,
}: DataRowProps): React.ReactElement {
  return (
    <div className={styles.row} data-alarm={alarm}>
      <span className={styles.label}>{label}</span>
      <span className={styles.leader} aria-hidden="true" />
      <span className={styles.value} data-mono={mono} data-emphasize={emphasize}>
        {children}
      </span>
    </div>
  )
}
