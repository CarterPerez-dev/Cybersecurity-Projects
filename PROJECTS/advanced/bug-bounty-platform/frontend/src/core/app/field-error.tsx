// ===================
// © AngelaMos | 2026
// field-error.tsx
//
// Message below a field that says what is wrong with it
//
// A form shows it once somebody has tried to send it. The field names the ID in
// aria-describedby, so that a screen reader reads the message with the field.
//
// Key components:
//   FieldError - the message, or nothing while there is none
//
// Connects to:
//   edit.tsx, new.tsx - the response time and the rewards of a program
//   company/reports/[id].tsx, admin/reports/index.tsx - the bounty of a report
// ===================

import styles from './field-error.module.scss'

interface FieldErrorProps {
  id: string
  message: string | undefined
}

export function FieldError({
  id,
  message,
}: FieldErrorProps): React.ReactElement | null {
  if (message === undefined) return null

  return (
    <span id={id} role="alert" className={styles.message}>
      {message}
    </span>
  )
}
