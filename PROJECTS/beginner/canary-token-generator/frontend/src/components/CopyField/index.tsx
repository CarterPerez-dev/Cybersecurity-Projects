// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Shows a value next to a button that copies it
//
// The button says "copied" for 1.2 seconds. Browsers have navigator.clipboard
// only on https and on localhost. On any other address the copy fails, and a
// toast says so.
//
// Key components:
//   CopyField - Takes the value, a label and fullWidth
//
// Connects to:
//   result.tsx, index.tsx (manage) - show the URLs of a token
//   artifact.tsx - shows a URL or a connection string
//   App.tsx - has the Toaster for the toast
// ===================

import { useState } from 'react'
import { toast } from 'sonner'
import styles from './CopyField.module.scss'

type CopyFieldProps = {
  value: string
  label?: string
  fullWidth?: boolean
}

const COPY_FEEDBACK_MS = 1200

export function CopyField({
  value,
  label,
  fullWidth = false,
}: CopyFieldProps): React.ReactElement {
  const [copied, setCopied] = useState(false)

  async function handleCopy(): Promise<void> {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), COPY_FEEDBACK_MS)
    } catch (_err) {
      toast.error('Copy failed — your browser blocked clipboard access')
    }
  }

  return (
    <div className={styles.field} data-full={fullWidth}>
      {label ? <span className={styles.label}>{label}</span> : null}
      <code className={styles.value}>{value}</code>
      <button
        type="button"
        className={styles.copy}
        onClick={handleCopy}
        aria-label={`Copy ${label ?? 'value'}`}
      >
        {copied ? 'copied' : 'copy'}
      </button>
    </div>
  )
}
