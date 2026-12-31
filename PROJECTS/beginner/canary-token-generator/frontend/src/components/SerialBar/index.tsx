// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Token ID under a row of bars that looks like a barcode
//
// There are 22 bars, and a character of the ID decides whether a bar is filled.
// It is only decoration. No scanner can read it, and two IDs can look the same.
//
// Key components:
//   SerialBar - Takes the ID, and a prefix that is SN by default
//
// Connects to:
//   result.tsx, index.tsx (manage) - put it on the lower edge of a SpecimenCard
// ===================

import { useMemo } from 'react'
import styles from './SerialBar.module.scss'

type SerialBarProps = {
  value: string
  prefix?: string
}

const BAR_COUNT = 22
const FALLBACK_BARS = '▮▯▮▮▯▮▯▯▮▮▯▮▮▯▮▯▮▮▯▮▯▮'

function fingerprintToBars(value: string): string {
  if (value.length === 0) {
    return FALLBACK_BARS
  }
  let acc = ''
  for (let i = 0; i < BAR_COUNT; i += 1) {
    const ch = value.charCodeAt(i % value.length)
    acc += (ch & 1) === 0 ? '▮' : '▯'
  }
  return acc
}

export function SerialBar({
  value,
  prefix = 'SN',
}: SerialBarProps): React.ReactElement {
  const bars = useMemo(() => fingerprintToBars(value), [value])
  return (
    <div className={styles.serial}>
      <span className={styles.prefix}>{prefix}</span>
      <span className={styles.bars} aria-hidden="true">
        {bars}
      </span>
      <span className={styles.code}>{value}</span>
    </div>
  )
}
