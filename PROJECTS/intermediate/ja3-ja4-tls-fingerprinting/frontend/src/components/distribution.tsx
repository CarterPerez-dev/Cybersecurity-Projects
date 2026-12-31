// ===================
// ©AngelaMos | 2026
// distribution.tsx
//
// Panel with two bar charts, entries by category and alerts by rule
//
// Each chart has a scale of its own, and its largest bar fills the width. No
// bar is shorter than 2.5 percent, so that a small number can still be seen.
// Until the server has answered, only the second chart says that it has not.
//
// Key components:
//   Distribution - Takes a class name, and loads the numbers itself
//
// Connects to:
//   index.tsx (scope) - shows it beside the live stream
//   index.ts (hooks) - useStats() loads the numbers
//   styles.scss - has a color for every data-cat and data-rule
//   marks.tsx - has the frame
// ===================

import { useStats } from '@/api/hooks'
import { NO_ANSWER } from '@/config'
import { cx } from './cx'
import styles from './distribution.module.scss'
import { CropFrame } from './marks'

function Bar({
  label,
  value,
  max,
  attr,
}: {
  label: string
  value: number
  max: number
  attr: Record<string, string>
}): React.ReactElement {
  const pct = max > 0 ? Math.max(2.5, (value / max) * 100) : 0
  return (
    <div className={styles.bar} {...attr}>
      <span className={styles.barLabel}>{label}</span>
      <span className={styles.track}>
        <span className={styles.fill} style={{ width: `${pct}%` }} />
      </span>
      <span className={styles.value}>{value.toLocaleString()}</span>
    </div>
  )
}

export function Distribution({
  className,
}: {
  className?: string
}): React.ReactElement {
  const { data, isSuccess } = useStats()
  const categories = data?.intel.by_category ?? []
  const rules = data?.alerts_by_rule ?? []
  const catMax = Math.max(1, ...categories.map((row) => row.records))
  const ruleMax = Math.max(1, ...rules.map((row) => row.count))

  return (
    <CropFrame
      label="distribution // census"
      className={cx(styles.frame, className)}
    >
      <div className={styles.body}>
        <div className={styles.group}>
          <div className={styles.groupHead}>intel corpus / category</div>
          {categories.map((row) => (
            <Bar
              key={row.category}
              label={row.category}
              value={row.records}
              max={catMax}
              attr={{ 'data-cat': row.category }}
            />
          ))}
        </div>

        <div className={styles.group}>
          <div className={styles.groupHead}>alerts raised / rule</div>
          {rules.length === 0 ? (
            <div className={styles.empty}>
              {isSuccess ? 'no rules have fired on this link' : NO_ANSWER}
            </div>
          ) : (
            rules.map((row) => (
              <Bar
                key={row.rule}
                label={row.rule}
                value={row.count}
                max={ruleMax}
                attr={{ 'data-rule': row.rule }}
              />
            ))
          )}
        </div>
      </div>
    </CropFrame>
  )
}
