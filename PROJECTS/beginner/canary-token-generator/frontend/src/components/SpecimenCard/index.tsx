// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Card that looks like the label of a specimen, and the sections in it
//
// The tag sits on the upper edge of the card, and the serial on the lower one.
//
// Key components:
//   SpecimenCard - Takes tag, serial, tone and dense
//   SpecimenCardSection - Takes a label, which becomes its heading
//
// Connects to:
//   result.tsx, index.tsx (manage) - show a token on it
//   index.tsx (SerialBar) - is what both of them pass as serial
// ===================

import type { PropsWithChildren, ReactNode } from 'react'
import styles from './SpecimenCard.module.scss'

type SpecimenCardProps = PropsWithChildren<{
  tag?: ReactNode
  serial?: ReactNode
  tone?: 'paper' | 'ink' | 'alarm'
  dense?: boolean
}>

export function SpecimenCard({
  children,
  tag,
  serial,
  tone = 'paper',
  dense = false,
}: SpecimenCardProps): React.ReactElement {
  return (
    <article className={styles.card} data-tone={tone} data-dense={dense}>
      {tag ? <span className={styles.tag}>{tag}</span> : null}
      <div className={styles.body}>{children}</div>
      {serial ? <span className={styles.serial}>{serial}</span> : null}
    </article>
  )
}

export function SpecimenCardSection({
  children,
  label,
}: PropsWithChildren<{ label?: ReactNode }>): React.ReactElement {
  return (
    <section className={styles.section}>
      {label ? <header className={styles.sectionHead}>{label}</header> : null}
      <div className={styles.sectionBody}>{children}</div>
    </section>
  )
}
