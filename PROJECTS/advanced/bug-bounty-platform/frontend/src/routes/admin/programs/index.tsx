// ===================
// AngelaMos | 2026
// index.tsx
//
// Admin page that lists all programs and can edit or delete each of them
//
// Only the status and the visibility can be edited here, the rest is up to the
// company. Saving sends the one that was changed, so the other stays as the
// company has set it in the meantime. If the answer is lost, the next save sends it
// again, because nobody knows if it is stored. The reports to a program are deleted
// together with it.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   EditProgram, DeleteProgram - the dialogs, each with its own mutation
//
// Connects to:
//   useAdmin.ts - loads the list page by page and sends the changes
//   changed.fields.ts - finds the fields that a save has to send
//   admin.types.ts - AdminProgramResponse, one row with its company
//   program.types.ts - STATUS_LABELS and VISIBILITY_LABELS
//   modal.tsx, load-error.tsx - the frame of a dialog, and a list that is missing
//   routers.tsx - loads the page for admins
// ===================

import { useState } from 'react'
import { LuPencil, LuTrash2 } from 'react-icons/lu'
import {
  useAdminDeleteProgram,
  useAdminPrograms,
  useAdminUpdateProgram,
} from '@/api/hooks'
import {
  type AdminProgramResponse,
  type ProgramStatus,
  type ProgramVisibility,
  STATUS_LABELS,
  VISIBILITY_LABELS,
} from '@/api/types'
import { PAGINATION } from '@/config'
import { LoadError } from '@/core/app/load-error'
import { Modal } from '@/core/app/modal'
import { changedFields, useKnownFields } from '@/core/lib'
import styles from './programs.module.scss'

type ModalState =
  | { type: 'closed' }
  | { type: 'edit'; program: AdminProgramResponse }
  | { type: 'delete'; program: AdminProgramResponse }

interface ProgramDialogProps {
  program: AdminProgramResponse
  onClose: () => void
}

function EditProgram({
  program,
  onClose,
}: ProgramDialogProps): React.ReactElement {
  const updateProgram = useAdminUpdateProgram()
  const { known, forgetUnlessRefused } = useKnownFields(program)

  const handleUpdate = (formData: FormData): void => {
    const edited = {
      status: formData.get('status') as ProgramStatus,
      visibility: formData.get('visibility') as ProgramVisibility,
    }

    const data = changedFields(edited, known)
    updateProgram.mutate(
      { id: program.id, data },
      { onSuccess: onClose, onError: forgetUnlessRefused(data) }
    )
  }

  return (
    <Modal
      title="Edit Program"
      submitLabel="Save"
      pendingLabel="Saving..."
      isPending={updateProgram.isPending}
      onSubmit={handleUpdate}
      onClose={onClose}
    >
      <div className={styles.programLabel}>
        {program.name}
        <span className={styles.programSubLabel}>
          by {program.company_name ?? program.company_email}
        </span>
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editStatus">
          Status
        </label>
        <select
          id="editStatus"
          name="status"
          className={styles.select}
          defaultValue={program.status}
        >
          {Object.entries(STATUS_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editVisibility">
          Visibility
        </label>
        <select
          id="editVisibility"
          name="visibility"
          className={styles.select}
          defaultValue={program.visibility}
        >
          {Object.entries(VISIBILITY_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
    </Modal>
  )
}

function DeleteProgram({
  program,
  onClose,
}: ProgramDialogProps): React.ReactElement {
  const deleteProgram = useAdminDeleteProgram()

  return (
    <Modal
      title="Delete Program"
      submitLabel="Delete"
      pendingLabel="Deleting..."
      isPending={deleteProgram.isPending}
      isDeletion
      onSubmit={() => deleteProgram.mutate(program.id, { onSuccess: onClose })}
      onClose={onClose}
    >
      <p className={styles.deleteText}>
        Are you sure you want to delete{' '}
        <span className={styles.deleteName}>{program.name}</span>? This will
        permanently remove the program and all associated data.
      </p>
    </Modal>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const [statusFilter, setStatusFilter] = useState<string>('')
  const [modal, setModal] = useState<ModalState>({ type: 'closed' })

  const { data, error, refetch } = useAdminPrograms({
    page,
    size: PAGINATION.DEFAULT_SIZE,
    status: statusFilter || undefined,
  })

  const closeModal = (): void => setModal({ type: 'closed' })

  const totalPages = Math.max(
    Math.ceil((data?.total ?? 0) / PAGINATION.DEFAULT_SIZE),
    PAGINATION.DEFAULT_PAGE
  )
  if (data && page > totalPages) setPage(totalPages)

  return (
    <div className={styles.page}>
      <div className={styles.header}>
        <h1 className={styles.title}>Programs</h1>
        <select
          className={styles.filterSelect}
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value)
            setPage(1)
          }}
        >
          <option value="">All Statuses</option>
          {Object.entries(STATUS_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>

      <div className={styles.table}>
        <div className={styles.tableHeader}>
          <div className={styles.tableHeaderCell}>Program</div>
          <div className={styles.tableHeaderCell}>Company</div>
          <div className={styles.tableHeaderCell}>Status</div>
          <div className={styles.tableHeaderCell}>Visibility</div>
          <div className={styles.tableHeaderCell}>Reports</div>
          <div className={styles.tableHeaderCell}>Actions</div>
        </div>

        <div className={styles.tableBody}>
          {!data &&
            (error ? (
              <LoadError subject="programs" error={error} onRetry={refetch} />
            ) : (
              <div className={styles.loading}>Loading...</div>
            ))}

          {data?.items.length === 0 && (
            <div className={styles.empty}>No programs found</div>
          )}

          {data?.items.map((program) => (
            <div key={program.id} className={styles.tableRow}>
              <div className={styles.tableCell} data-label="Program">
                <div className={styles.programInfo}>
                  <span className={styles.programName}>{program.name}</span>
                  <span className={styles.programSlug}>/{program.slug}</span>
                </div>
              </div>
              <div className={styles.tableCell} data-label="Company">
                <div className={styles.companyInfo}>
                  <span className={styles.companyName}>
                    {program.company_name ?? 'N/A'}
                  </span>
                  <span className={styles.companyEmail}>
                    {program.company_email}
                  </span>
                </div>
              </div>
              <div className={styles.tableCell} data-label="Status">
                <span className={`${styles.badge} ${styles[program.status]}`}>
                  {STATUS_LABELS[program.status]}
                </span>
              </div>
              <div className={styles.tableCell} data-label="Visibility">
                <span className={styles.visibility}>
                  {VISIBILITY_LABELS[program.visibility]}
                </span>
              </div>
              <div className={styles.tableCell} data-label="Reports">
                <span className={styles.reportCount}>{program.report_count}</span>
              </div>
              <div className={styles.actions}>
                <button
                  type="button"
                  className={styles.actionBtn}
                  onClick={() => setModal({ type: 'edit', program })}
                  aria-label="Edit program"
                >
                  <LuPencil />
                </button>
                <button
                  type="button"
                  className={`${styles.actionBtn} ${styles.delete}`}
                  onClick={() => setModal({ type: 'delete', program })}
                  aria-label="Delete program"
                >
                  <LuTrash2 />
                </button>
              </div>
            </div>
          ))}
        </div>

        {data && data.total > PAGINATION.DEFAULT_SIZE && (
          <div className={styles.pagination}>
            <span className={styles.paginationInfo}>
              Page {page} of {totalPages} ({data.total} programs)
            </span>
            <div className={styles.paginationBtns}>
              <button
                type="button"
                className={styles.paginationBtn}
                onClick={() => setPage((p) => p - 1)}
                disabled={page <= 1}
              >
                Previous
              </button>
              <button
                type="button"
                className={styles.paginationBtn}
                onClick={() => setPage((p) => p + 1)}
                disabled={page >= totalPages}
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {modal.type === 'edit' && (
        <EditProgram
          key={modal.program.id}
          program={modal.program}
          onClose={closeModal}
        />
      )}
      {modal.type === 'delete' && (
        <DeleteProgram
          key={modal.program.id}
          program={modal.program}
          onClose={closeModal}
        />
      )}
    </div>
  )
}

Component.displayName = 'AdminPrograms'
