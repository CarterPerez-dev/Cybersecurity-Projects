// ===================
// © AngelaMos | 2026
// overtaken.tsx
//
// Says that a field was changed on the server while somebody was editing it
//
// The form shows the newer value by then. A short one is entered again quickly, so
// its field is only named. A text can be the work of hours, so it is shown below
// the newer one with a button for each of the two. A form should make the field
// read-only until one is chosen, because what is typed there takes the place of the
// text that waits. After that the focus is in the field.
//
// Key components:
//   OvertakenText - the own text, and the choice between the two
//   OvertakenFields - the names of short fields
//
// Connects to:
//   edits.ts - useEdits finds the fields
//   edit.tsx, company/reports/[id].tsx, report-form.tsx, settings/index.tsx - show it
// ===================

import styles from './overtaken.module.scss'

interface OvertakenTextProps {
  fieldId: string
  text: string
  onUse: () => void
  onDiscard: () => void
}

export function OvertakenText({
  fieldId,
  text,
  onUse,
  onDiscard,
}: OvertakenTextProps): React.ReactElement {
  const choose = (apply: () => void): void => {
    apply()
    document.getElementById(fieldId)?.focus()
  }

  return (
    <div className={styles.overtaken}>
      <p role="status" className={styles.message}>
        This was changed after you had begun to edit it. Your text is not saved:
      </p>
      <p className={styles.text}>{text.trim() || '(empty)'}</p>
      <div className={styles.actions}>
        <button
          type="button"
          className={styles.button}
          onClick={() => choose(onUse)}
        >
          Use My Text
        </button>
        <button
          type="button"
          className={styles.button}
          onClick={() => choose(onDiscard)}
        >
          Discard My Text
        </button>
      </div>
    </div>
  )
}

export function OvertakenFields({
  labels,
}: {
  labels: string[]
}): React.ReactElement | null {
  if (labels.length === 0) return null

  return (
    <p role="status" className={styles.message}>
      Changed in the meantime: {labels.join(', ')}. The form shows what is saved
      now, not what you had entered.
    </p>
  )
}
