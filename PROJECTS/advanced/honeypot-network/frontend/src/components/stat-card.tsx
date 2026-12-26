// ©AngelaMos | 2026
// stat-card.tsx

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
