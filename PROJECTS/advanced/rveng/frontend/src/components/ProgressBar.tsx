// ===================
// © AngelaMos | 2026
// ProgressBar.tsx
//
// Bar that shows how many of the challenges are solved
//
// Both numbers come from the API, which only counts challenges that it has
// loaded. One that was solved and then removed counts in neither of them.
//
// Key components:
//   ProgressBar - takes solved and total
//
// Connects to:
//   index.tsx (browser) - shows it above the list
//   routes.py - get_progress() counts the challenges
// ===================

import styles from './ProgressBar.module.scss'

interface ProgressBarProps {
  solved: number
  total: number
}

export function ProgressBar({
  solved,
  total,
}: ProgressBarProps): React.ReactElement {
  const pct = total > 0 ? Math.round((solved / total) * 100) : 0
  return (
    <div className={styles.wrap}>
      <div className={styles.label}>
        <span>Progress</span>
        <span>
          {solved} / {total}
        </span>
      </div>
      <div className={styles.track}>
        <div className={styles.fill} style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}
