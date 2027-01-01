// ===================
// ©AngelaMos | 2026
// errorToasts.test.ts
//
// Tests for the message that a user sees when a change fails
//
// Tests:
//   Every refused change is shown with the reason that the backend gives
//   A bot only counts as registered if Telegram has accepted its webhook
//   A fault of the server is shown without its details
//
// Connects to:
//   useAuth.ts, useUsers.ts, useAdmin.ts - their hooks are under test
//   useNotifications.ts, useAlerts.ts - their hooks as well
//   harness.tsx - fakeBackend() answers the requests, submit() runs a hook
// ===================

import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import { fakeBackend, submit, USER } from '@/test/harness'
import {
  useAdminCreateUser,
  useAdminDeleteUser,
  useAdminUpdateUser,
} from './useAdmin'
import { useDeleteAlertRule, useUpdateAlertRule } from './useAlerts'
import {
  useChangePassword,
  useEndSession,
  useLogin,
  useLogoutAll,
} from './useAuth'
import {
  useCreateChannel,
  useDeleteChannel,
  useRegisterTelegram,
  useTestChannel,
  useTestTelegram,
  useUnlinkTelegram,
} from './useNotifications'
import { useRegister, useUpdateEmail, useUpdateProfile } from './useUsers'

const { email, name } = USER
const password = 'correct horse'

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(toast, 'error').mockClear()
  vi.spyOn(toast, 'success').mockClear()
})

const changePassword = (): Promise<void> =>
  submit(useChangePassword, { current_password: 'typo', new_password: password })

it.each<[string, () => Promise<void>, string]>([
  ['a login', () => submit(useLogin, { email, password }), 'Login failed'],
  [
    'a registration',
    () => submit(useRegister, { email, name, password }),
    'Failed to create user',
  ],
  ['a new password', changePassword, 'Failed to change password'],
  [
    'a new name',
    () => submit(useUpdateProfile, { name }),
    'Failed to update user',
  ],
  [
    'a new email address',
    () =>
      submit(useUpdateEmail, { current_password: password, new_email: email }),
    'Failed to update email',
  ],
  [
    'the end of a session',
    () => submit(useEndSession, 's1'),
    'Failed to end the session',
  ],
  [
    'the end of all sessions',
    () => submit(useLogoutAll, undefined),
    'Failed to sign out everywhere',
  ],
  [
    'a new account from an admin',
    () => submit(useAdminCreateUser, { email, name, password }),
    'Failed to create user',
  ],
  [
    'a change of an account',
    () => submit(useAdminUpdateUser, { id: 'u1', data: { name } }),
    'Failed to update user',
  ],
  [
    'the removal of an account',
    () => submit(useAdminDeleteUser, 'u1'),
    'Failed to delete user',
  ],
  [
    'a new channel',
    () =>
      submit(useCreateChannel, {
        type: 'slack' as const,
        label: 'mine',
        webhook_url: 'https://example.com',
      }),
    'Failed to add notification channel',
  ],
  [
    'the removal of a channel',
    () => submit(useDeleteChannel, 'c1'),
    'Failed to remove notification channel',
  ],
  [
    'a test of a channel',
    () => submit(useTestChannel, 'c1'),
    'Test notification failed',
  ],
  [
    'a new bot',
    () => submit(useRegisterTelegram, { bot_token: '1234567890:token' }),
    'Failed to register Telegram bot',
  ],
  [
    'the removal of a bot',
    () => submit(useUnlinkTelegram, undefined),
    'Failed to unlink Telegram',
  ],
  [
    'a test of a bot',
    () => submit(useTestTelegram, undefined),
    'Test notification failed',
  ],
  [
    'a change of a rule',
    () => submit(useUpdateAlertRule, { id: 'r1', patch: { enabled: false } }),
    'Failed to update alert rule',
  ],
  [
    'the removal of a rule',
    () => submit(useDeleteAlertRule, 'r1'),
    'Failed to remove rule',
  ],
])('says why the server refused %s', async (_, change, summary) => {
  fakeBackend(() => ({ status: 403, data: { message: 'the reason' } }))
  await change()
  expect(toast.error).toHaveBeenLastCalledWith(`${summary}: the reason`)
})

it('tells a bot that Telegram accepts from one that it refuses', async () => {
  let isAccepted = false
  fakeBackend(() => ({
    data: { webhook_url: '', webhook_registered: isAccepted, link_code: '' },
  }))
  const register = (): Promise<void> =>
    submit(useRegisterTelegram, { bot_token: '1234567890:token' })

  await register()
  expect(toast.success).not.toHaveBeenCalled()
  expect(toast.error).toHaveBeenCalledExactlyOnceWith(
    'The bot is saved, but Telegram did not accept its webhook'
  )

  isAccepted = true
  await register()
  expect(toast.error).toHaveBeenCalledOnce()
  expect(toast.success).toHaveBeenCalledExactlyOnceWith('Telegram bot registered')
})

it('leaves the details of a server fault out', async () => {
  fakeBackend(() => ({ status: 500, data: { message: 'pq: deadlock' } }))
  await changePassword()
  expect(toast.error).toHaveBeenLastCalledWith('Failed to change password')
})
