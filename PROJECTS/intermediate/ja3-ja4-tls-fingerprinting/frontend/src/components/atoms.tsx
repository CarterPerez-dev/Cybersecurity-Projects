// ===================
// ©AngelaMos | 2026
// atoms.tsx
//
// Small tags for a severity, a verdict, a category, a rule and a kind
//
// The first three only set an attribute, such as data-sev. Their color comes
// from styles.scss, which has an --accent for every value, so a new word needs
// one there.
//
// Key components:
//   SeverityTag, RuleTag - For an alert
//   CategoryTag, KindTag - For an entry of the catalogue
//   VerdictBadge - For the verdict of a lookup, not used yet
//
// Connects to:
//   alert-feed.tsx, anomaly.tsx, live-stream.tsx - tag their alerts
//   search-panel.tsx - tags the entries it finds
//   styles.scss - sets --accent
// ===================

import type { Category, FpKind, Rule, Severity, Verdict } from '@/api/types'
import styles from './atoms.module.scss'
import { cx } from './cx'

export function SeverityTag({
  severity,
  className,
}: {
  severity: Severity
  className?: string
}): React.ReactElement {
  return (
    <span className={cx(styles.sev, className)} data-sev={severity}>
      {severity}
    </span>
  )
}

export function VerdictBadge({
  verdict,
}: {
  verdict: Verdict
}): React.ReactElement {
  return (
    <span className={styles.verdict} data-verdict={verdict}>
      {verdict}
    </span>
  )
}

export function CategoryTag({
  category,
}: {
  category: Category
}): React.ReactElement {
  return (
    <span className={styles.cat} data-cat={category}>
      {category}
    </span>
  )
}

export function RuleTag({ rule }: { rule: Rule }): React.ReactElement {
  return <span className={styles.rule}>{rule}</span>
}

export function KindTag({ kind }: { kind: FpKind }): React.ReactElement {
  return <span className={styles.kind}>{kind}</span>
}
