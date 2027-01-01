// ===================
// ©AngelaMos | 2025
// index.tsx
//
// Admin page that lists all accounts and creates, edits and deletes them
//
// It is at /admin/users, because /admin shows the statistics. A zod schema
// checks both forms, and a toast names the first mistake. An edit sends only what
// was changed, so all other fields stay as another admin has set them since the
// dialog opened. If the answer is lost, the next save sends the same fields again,
// because nobody knows if they are stored. An empty name clears the old one, and a
// role that is not known here stays until somebody picks another.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   CreateUser, EditUser, DeleteUser - the dialogs, each with its own mutation
//
// Connects to:
//   useAdmin.ts - loads the list page by page and sends the changes
//   changed.fields.ts - finds the fields that a save has to send
//   user.types.ts - the schemas that check the forms
//   auth.types.ts - ASSIGNABLE_ROLE_LABELS, the roles that an admin can give
//   modal.tsx, load-error.tsx - the frame of a dialog, and a list that is missing
//   routers.tsx - loads the page for admins
// ===================

import { useState } from 'react'
import { LuPencil, LuTrash2 } from 'react-icons/lu'
import { toast } from 'sonner'
import {
  useAdminCreateUser,
  useAdminDeleteUser,
  useAdminUpdateUser,
  useAdminUsers,
} from '@/api/hooks'
import {
  ASSIGNABLE_ROLE_LABELS,
  adminUserCreateRequestSchema,
  adminUserUpdateRequestSchema,
  UNKNOWN_ROLE_LABEL,
  type UserResponse,
  UserRole,
} from '@/api/types'
import { PAGINATION, PASSWORD_HINT } from '@/config'
import { LoadError } from '@/core/app/load-error'
import { Modal } from '@/core/app/modal'
import { changedFields, useKnownFields } from '@/core/lib'
import styles from './admin.module.scss'

type ModalState =
  | { type: 'closed' }
  | { type: 'create' }
  | { type: 'edit'; user: UserResponse }
  | { type: 'delete'; user: UserResponse }

interface DialogProps {
  onClose: () => void
}

interface UserDialogProps extends DialogProps {
  user: UserResponse
}

function CreateUser({ onClose }: DialogProps): React.ReactElement {
  const createUser = useAdminCreateUser()

  const handleCreate = (formData: FormData): void => {
    const result = adminUserCreateRequestSchema.safeParse({
      email: formData.get('email'),
      password: formData.get('password'),
      full_name: formData.get('fullName') || undefined,
      role: formData.get('role'),
      is_active: formData.get('isActive') === 'on',
    })

    if (!result.success) {
      toast.error(result.error.issues[0].message)
      return
    }

    createUser.mutate(result.data, { onSuccess: onClose })
  }

  return (
    <Modal
      title="Create User"
      submitLabel="Create"
      pendingLabel="Creating..."
      isPending={createUser.isPending}
      onSubmit={handleCreate}
      onClose={onClose}
    >
      <div className={styles.field}>
        <label className={styles.label} htmlFor="email">
          Email
        </label>
        <input
          id="email"
          name="email"
          type="email"
          className={styles.input}
          required
        />
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="password">
          Password
        </label>
        <input
          id="password"
          name="password"
          type="password"
          className={styles.input}
          required
        />
        <span className={styles.hint}>{PASSWORD_HINT}</span>
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="fullName">
          Full Name
        </label>
        <input
          id="fullName"
          name="fullName"
          type="text"
          className={styles.input}
        />
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="role">
          Role
        </label>
        <select id="role" name="role" className={styles.select}>
          {Object.entries(ASSIGNABLE_ROLE_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <label className={styles.checkbox}>
        <input type="checkbox" name="isActive" defaultChecked />
        <span>Active</span>
      </label>
    </Modal>
  )
}

function EditUser({ user, onClose }: UserDialogProps): React.ReactElement {
  const updateUser = useAdminUpdateUser()
  const { known, forgetUnlessRefused } = useKnownFields(user)

  const handleUpdate = (formData: FormData): void => {
    const edited = {
      email: formData.get('email'),
      full_name: String(formData.get('fullName')).trim() || null,
      role: formData.get('role'),
      is_active: formData.get('isActive') === 'on',
    }
    const result = adminUserUpdateRequestSchema.safeParse(
      changedFields(edited, known)
    )

    if (!result.success) {
      toast.error(result.error.issues[0].message)
      return
    }

    const { data } = result
    updateUser.mutate(
      { id: user.id, data },
      { onSuccess: onClose, onError: forgetUnlessRefused(data) }
    )
  }

  return (
    <Modal
      title="Edit User"
      submitLabel="Save"
      pendingLabel="Saving..."
      isPending={updateUser.isPending}
      onSubmit={handleUpdate}
      onClose={onClose}
    >
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editEmail">
          Email
        </label>
        <input
          id="editEmail"
          name="email"
          type="email"
          className={styles.input}
          defaultValue={user.email}
          required
        />
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editFullName">
          Full Name
        </label>
        <input
          id="editFullName"
          name="fullName"
          type="text"
          className={styles.input}
          defaultValue={user.full_name ?? ''}
        />
      </div>
      <div className={styles.field}>
        <label className={styles.label} htmlFor="editRole">
          Role
        </label>
        <select
          id="editRole"
          name="role"
          className={styles.select}
          defaultValue={user.role}
        >
          {user.role === UserRole.UNKNOWN && (
            <option value={UserRole.UNKNOWN}>{UNKNOWN_ROLE_LABEL}</option>
          )}
          {Object.entries(ASSIGNABLE_ROLE_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <label className={styles.checkbox}>
        <input type="checkbox" name="isActive" defaultChecked={user.is_active} />
        <span>Active</span>
      </label>
    </Modal>
  )
}

function DeleteUser({ user, onClose }: UserDialogProps): React.ReactElement {
  const deleteUser = useAdminDeleteUser()

  return (
    <Modal
      title="Delete User"
      submitLabel="Delete"
      pendingLabel="Deleting..."
      isPending={deleteUser.isPending}
      isDeletion
      onSubmit={() => deleteUser.mutate(user.id, { onSuccess: onClose })}
      onClose={onClose}
    >
      <p className={styles.deleteText}>
        Are you sure you want to delete{' '}
        <span className={styles.deleteEmail}>{user.email}</span>? This action
        cannot be undone.
      </p>
    </Modal>
  )
}

export function Component(): React.ReactElement {
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const [modal, setModal] = useState<ModalState>({ type: 'closed' })

  const { data, error, refetch } = useAdminUsers({
    page,
    size: PAGINATION.DEFAULT_SIZE,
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
        <h1 className={styles.title}>Users</h1>
        <button
          type="button"
          className={styles.createBtn}
          onClick={() => setModal({ type: 'create' })}
        >
          Create User
        </button>
      </div>

      <div className={styles.table}>
        <div className={styles.tableHeader}>
          <div className={styles.tableHeaderCell}>Email</div>
          <div className={styles.tableHeaderCell}>Name</div>
          <div className={styles.tableHeaderCell}>Role</div>
          <div className={styles.tableHeaderCell}>Status</div>
          <div className={styles.tableHeaderCell}>Actions</div>
        </div>

        <div className={styles.tableBody}>
          {!data &&
            (error ? (
              <LoadError subject="users" error={error} onRetry={refetch} />
            ) : (
              <div className={styles.loading}>Loading...</div>
            ))}

          {data?.items.length === 0 && (
            <div className={styles.empty}>No users found</div>
          )}

          {data?.items.map((user) => (
            <div key={user.id} className={styles.tableRow}>
              <div className={styles.tableCell} data-label="Email">
                <span className={styles.email}>{user.email}</span>
              </div>
              <div className={styles.tableCell} data-label="Name">
                {user.full_name ?? '—'}
              </div>
              <div className={styles.tableCell} data-label="Role">
                <span
                  className={`${styles.badge} ${user.role === UserRole.ADMIN ? styles.admin : styles.user}`}
                >
                  {user.role}
                </span>
              </div>
              <div className={styles.tableCell} data-label="Status">
                <span
                  className={`${styles.badge} ${user.is_active ? styles.active : styles.inactive}`}
                >
                  {user.is_active ? 'Active' : 'Inactive'}
                </span>
              </div>
              <div className={styles.actions}>
                <button
                  type="button"
                  className={styles.actionBtn}
                  onClick={() => setModal({ type: 'edit', user })}
                  aria-label="Edit user"
                >
                  <LuPencil />
                </button>
                <button
                  type="button"
                  className={`${styles.actionBtn} ${styles.delete}`}
                  onClick={() => setModal({ type: 'delete', user })}
                  aria-label="Delete user"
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
              Page {page} of {totalPages} ({data.total} users)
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

      {modal.type === 'create' && <CreateUser onClose={closeModal} />}
      {modal.type === 'edit' && (
        <EditUser key={modal.user.id} user={modal.user} onClose={closeModal} />
      )}
      {modal.type === 'delete' && (
        <DeleteUser key={modal.user.id} user={modal.user} onClose={closeModal} />
      )}
    </div>
  )
}

Component.displayName = 'AdminUsers'
