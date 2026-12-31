// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Band of printed dots that separates the headline from the rest of a page
//
// Key components:
//   Halftone - Takes a density and a height in pixels
//
// Connects to:
//   index.tsx (landing), index.tsx (manage) - show one each
// ===================

import styles from './Halftone.module.scss'

type HalftoneProps = {
  density?: 'sparse' | 'normal' | 'dense'
  height?: number
}

export function Halftone({
  density = 'normal',
  height = 24,
}: HalftoneProps): React.ReactElement {
  return (
    <div
      className={styles.halftone}
      data-density={density}
      style={{ blockSize: `${height}px` }}
      aria-hidden="true"
    />
  )
}
