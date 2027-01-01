// ===================
// © AngelaMos | 2026
// modal.tsx
//
// Dialog over a page, with a form that can be sent or left
//
// A page makes each of its dialogs a component with a mutation of its own, and
// gives it the ID of the row as key. So no dialog shows what was typed for another
// row. TanStack Query drops onSuccess of a mutate call once its component is gone,
// so no answer closes a dialog that was opened after it.
//
// The fields are locked while they are being saved, because the dialog closes with
// the answer. A field that is locked loses the focus, and gets it back after a
// refusal. The dialog itself can always be closed. That does not stop the request,
// so its button says Close then and not Cancel, and a toast tells how it ended.
//
// Key components:
//   Modal - the frame with its buttons, the fields come from the page
//
// Connects to:
//   admin/index.tsx, admin/programs/index.tsx, admin/reports/index.tsx - use it
//   useAdmin.ts - the mutations, with a toast for each answer
// ===================

import { useEffect, useRef } from 'react'
import { LuX } from 'react-icons/lu'
import styles from './modal.module.scss'

interface ModalProps {
  title: string
  submitLabel: string
  pendingLabel: string
  isPending: boolean
  isDeletion?: boolean
  onSubmit: (data: FormData) => void
  onClose: () => void
  children: React.ReactNode
}

export function Modal({
  title,
  submitLabel,
  pendingLabel,
  isPending,
  isDeletion = false,
  onSubmit,
  onClose,
  children,
}: ModalProps): React.ReactElement {
  const lastFocus = useRef<HTMLElement>(null)

  useEffect(() => {
    if (!isPending) lastFocus.current?.focus()
  }, [isPending])

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>): void => {
    e.preventDefault()
    onSubmit(new FormData(e.currentTarget))
  }

  return (
    <div className={styles.modal}>
      <button
        type="button"
        className={styles.modalOverlay}
        onClick={onClose}
        onKeyDown={(e) => e.key === 'Escape' && onClose()}
        aria-label="Close modal"
      />
      <div className={styles.modalContent}>
        <div className={styles.modalHeader}>
          <h2 className={styles.modalTitle}>{title}</h2>
          <button
            type="button"
            className={styles.modalClose}
            onClick={onClose}
            aria-label="Close dialog"
          >
            <LuX />
          </button>
        </div>
        <form
          noValidate
          onSubmit={handleSubmit}
          onFocus={(e) => {
            lastFocus.current = e.target
          }}
        >
          <fieldset className={styles.fields} disabled={isPending}>
            {children}
          </fieldset>
          <div className={styles.actions}>
            <button type="button" className={styles.cancelBtn} onClick={onClose}>
              {isPending ? 'Close' : 'Cancel'}
            </button>
            <button
              type="submit"
              className={isDeletion ? styles.deleteBtn : styles.submitBtn}
              disabled={isPending}
            >
              {isPending ? pendingLabel : submitLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
