// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Small label with a colored background, for a state in a word or two
//
// Key components:
//   Pill - Takes a tone (paper, ink, alarm or signal) and a size
//
// Connects to:
//   result.tsx, index.tsx (manage) - show whether a token is armed
//   event-row.tsx - shows how the alert went
//   artifact.tsx - shows that a file is unreadable
// ===================

import type { PropsWithChildren } from 'react'
import styles from './Pill.module.scss'

type PillProps = PropsWithChildren<{
  tone?: 'paper' | 'ink' | 'alarm' | 'signal'
  size?: 'sm' | 'md'
}>

export function Pill({
  children,
  tone = 'paper',
  size = 'sm',
}: PillProps): React.ReactElement {
  return (
    <span className={styles.pill} data-tone={tone} data-size={size}>
      {children}
    </span>
  )
}
