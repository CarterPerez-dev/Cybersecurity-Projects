// ===================
// © AngelaMos | 2026
// notice.tsx
//
// Sentence above the button of a form, for somebody who is about to send it again
//
// A change has the same result if it is sent twice. A report, a comment or an asset
// is there twice then, and a report cannot be deleted. If its answer is lost, nobody
// knows if it is stored. So the form says where to look first. The sentence is on the
// page, because a toast is gone after a moment.
//
// Key components:
//   Notice - the sentence, which can have a link
//
// Connects to:
//   errors.ts - mayBeStored, whether there is a reason for one
//   submit.tsx, comments.tsx, edit.tsx - the forms
// ===================

import styles from './notice.module.scss'

export function Notice({
  children,
}: {
  children: React.ReactNode
}): React.ReactElement {
  return (
    <p role="status" className={styles.notice}>
      {children}
    </p>
  )
}
