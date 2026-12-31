// ===================
// ©AngelaMos | 2026
// stat-card.tsx
//
// Card with a label and one number of the dashboard
//
// A number that has not been loaded is shown as a dash, because a 0 would look
// like a quiet day. accent is the color of the number, as a CSS value.
//
// Connects to:
//   index.tsx (dashboard) - shows four of them at the top
// ===================

import styles from './stat-card.module.scss'

interface StatCardProps {
  label: string
  value: number | undefined
  accent?: string
}

export function StatCard({ label, value, accent }: StatCardProps) {
  return (
    <div className={styles.card}>
      <span className={styles.label}>{label}</span>
      <span
        className={styles.value}
        style={accent ? { color: accent } : undefined}
      >
        {value === undefined ? '\u2014' : value.toLocaleString()}
      </span>
    </div>
  )
}
