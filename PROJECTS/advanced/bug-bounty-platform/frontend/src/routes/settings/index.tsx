// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Settings page for the name, the password and the sessions of a user
//
// Both forms are checked before they are sent, and a toast names the first
// mistake. The name is sent if somebody has typed one. An empty one is sent as null,
// which clears it. An admin can change the name as well. Once that is loaded, the
// form shows it and says so. Logging out of all devices includes this one and leads
// to the login page.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   useUsers.ts - useCurrentUser loads the name, useUpdateProfile saves it
//   useAuth.ts - useChangePassword and useLogoutAll
//   auth.store.ts - useUser, for what is shown until the user is loaded
//   edits.ts, changed.fields.ts - what the form shows, and what is sent
//   overtaken.tsx - says that the name was changed by somebody else
//   user.types.ts, auth.types.ts - the schemas that check the forms
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { LuEye, LuEyeOff } from 'react-icons/lu'
import { toast } from 'sonner'
import { useChangePassword, useLogoutAll } from '@/api/hooks/useAuth'
import { useCurrentUser, useUpdateProfile } from '@/api/hooks/useUsers'
import { passwordChangeRequestSchema, userUpdateRequestSchema } from '@/api/types'
import { PASSWORD_HINT, USER_CONSTRAINTS } from '@/config'
import { OvertakenFields } from '@/core/app/overtaken'
import {
  changedFields,
  type Edits,
  fieldsOf,
  useEdits,
  useUser,
} from '@/core/lib'
import styles from './settings.module.scss'

interface Profile {
  fullName: string
}

const LABELS: Record<keyof Profile, string> = { fullName: 'Full Name' }

export function Component(): React.ReactElement {
  const knownUser = useUser()
  const { data: user = knownUser, dataUpdatedAt: loadedAt } = useCurrentUser()
  const updateProfile = useUpdateProfile()
  const changePassword = useChangePassword()
  const logoutAll = useLogoutAll()

  const [edits, setEdits] = useState<Edits<Profile>>({})
  const { values, overtaken, edit, send } = useEdits({
    saved: { fullName: user?.full_name ?? '' },
    loadedAt,
    edits,
    changeEdits: setEdits,
  })
  const replaced = fieldsOf(overtaken)

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showCurrentPassword, setShowCurrentPassword] = useState(false)
  const [showNewPassword, setShowNewPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)

  const handleProfileUpdate = (e: React.FormEvent): void => {
    e.preventDefault()

    const fullName = values.fullName.trim()
    const result = userUpdateRequestSchema.safeParse(
      changedFields({ full_name: fullName || null }, { ...user })
    )

    if (!result.success) {
      const firstError = result.error.issues[0]
      toast.error(firstError.message)
      return
    }

    send({ fullName }, updateProfile.mutateAsync(result.data), replaced)
  }

  const handlePasswordChange = (e: React.FormEvent): void => {
    e.preventDefault()

    if (newPassword !== confirmPassword) {
      toast.error('Passwords do not match')
      return
    }

    const result = passwordChangeRequestSchema.safeParse({
      current_password: currentPassword,
      new_password: newPassword,
    })

    if (!result.success) {
      const firstError = result.error.issues[0]
      toast.error(firstError.message)
      return
    }

    changePassword.mutate(result.data, {
      onSuccess: () => {
        setCurrentPassword('')
        setNewPassword('')
        setConfirmPassword('')
      },
    })
  }

  const handleLogoutAll = (): void => {
    if (
      !confirm(
        'This will log you out from all devices. Are you sure you want to continue?'
      )
    ) {
      return
    }

    logoutAll.mutate()
  }

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <h1 className={styles.title}>Settings</h1>
          <p className={styles.subtitle}>
            Manage your account settings and preferences
          </p>
        </div>

        <section className={styles.section}>
          <div className={styles.sectionHeader}>
            <h2 className={styles.sectionTitle}>Profile</h2>
            <p className={styles.sectionSubtitle}>
              Update your personal information
            </p>
          </div>

          <form className={styles.form} onSubmit={handleProfileUpdate}>
            <div className={styles.field}>
              <label className={styles.label} htmlFor="email">
                Email
              </label>
              <input
                id="email"
                type="email"
                className={styles.input}
                value={user?.email ?? ''}
                disabled
              />
              <p className={styles.hint}>Email cannot be changed</p>
            </div>

            <div className={styles.field}>
              <label className={styles.label} htmlFor="fullName">
                {LABELS.fullName}
              </label>
              <input
                id="fullName"
                type="text"
                className={styles.input}
                placeholder="Enter your full name"
                value={values.fullName}
                onChange={(e) => edit({ fullName: e.target.value })}
                maxLength={USER_CONSTRAINTS.FULL_NAME_MAX_LENGTH}
              />
              <OvertakenFields labels={replaced.map((field) => LABELS[field])} />
            </div>

            <button
              type="submit"
              className={styles.button}
              disabled={updateProfile.isPending}
            >
              {updateProfile.isPending ? 'Saving...' : 'Save Changes'}
            </button>
          </form>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHeader}>
            <h2 className={styles.sectionTitle}>Change Password</h2>
            <p className={styles.sectionSubtitle}>
              Update your password to keep your account secure
            </p>
          </div>

          <form className={styles.form} onSubmit={handlePasswordChange}>
            <div className={styles.field}>
              <label className={styles.label} htmlFor="currentPassword">
                Current Password
              </label>
              <div className={styles.inputWrapper}>
                <input
                  id="currentPassword"
                  type={showCurrentPassword ? 'text' : 'password'}
                  className={styles.input}
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  className={styles.eyeButton}
                  onClick={() => setShowCurrentPassword(!showCurrentPassword)}
                  aria-label={
                    showCurrentPassword ? 'Hide password' : 'Show password'
                  }
                >
                  {showCurrentPassword ? <LuEyeOff /> : <LuEye />}
                </button>
              </div>
            </div>

            <div className={styles.field}>
              <label className={styles.label} htmlFor="newPassword">
                New Password
              </label>
              <div className={styles.inputWrapper}>
                <input
                  id="newPassword"
                  type={showNewPassword ? 'text' : 'password'}
                  className={styles.input}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                />
                <button
                  type="button"
                  className={styles.eyeButton}
                  onClick={() => setShowNewPassword(!showNewPassword)}
                  aria-label={showNewPassword ? 'Hide password' : 'Show password'}
                >
                  {showNewPassword ? <LuEyeOff /> : <LuEye />}
                </button>
              </div>
              <p className={styles.hint}>{PASSWORD_HINT}</p>
            </div>

            <div className={styles.field}>
              <label className={styles.label} htmlFor="confirmPassword">
                Confirm New Password
              </label>
              <div className={styles.inputWrapper}>
                <input
                  id="confirmPassword"
                  type={showConfirmPassword ? 'text' : 'password'}
                  className={styles.input}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                />
                <button
                  type="button"
                  className={styles.eyeButton}
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                  aria-label={
                    showConfirmPassword ? 'Hide password' : 'Show password'
                  }
                >
                  {showConfirmPassword ? <LuEyeOff /> : <LuEye />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              className={styles.button}
              disabled={changePassword.isPending}
            >
              {changePassword.isPending ? 'Changing...' : 'Change Password'}
            </button>
          </form>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHeader}>
            <h2 className={styles.sectionTitle}>Account Management</h2>
            <p className={styles.sectionSubtitle}>
              Manage your account security and sessions
            </p>
          </div>

          <div className={styles.dangerZone}>
            <div className={styles.dangerItem}>
              <div className={styles.dangerContent}>
                <h3 className={styles.dangerTitle}>Logout All Devices</h3>
                <p className={styles.dangerDescription}>
                  Sign out from all active sessions on all devices
                </p>
              </div>
              <button
                type="button"
                className={styles.dangerButton}
                onClick={handleLogoutAll}
                disabled={logoutAll.isPending}
              >
                {logoutAll.isPending ? 'Logging out...' : 'Logout All'}
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  )
}

Component.displayName = 'Settings'
