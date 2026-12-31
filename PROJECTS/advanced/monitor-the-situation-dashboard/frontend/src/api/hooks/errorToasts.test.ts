// ===================
// ©AngelaMos | 2026
// errorToasts.test.ts
//
// Tests for the message that a user sees when a change fails
//
// Tests:
//   A refused password, email address or channel is shown with the reason
//   A fault of the server is shown without its details
//
// Connects to:
//   useAuth.ts, useUsers.ts, useNotifications.ts - their hooks are under test
//   harness.tsx - fakeBackend() answers the requests, submit() runs a hook
// ===================

import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import { fakeBackend, submit } from '@/test/harness'
import { useChangePassword } from './useAuth'
import { useCreateChannel } from './useNotifications'
import { useUpdateEmail } from './useUsers'

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(toast, 'error')
})

const passwords = { current_password: 'typo', new_password: 'new password' }

it('says why the server refused a change', async () => {
  fakeBackend(() => ({ status: 403, data: { message: 'the reason' } }))

  await submit(useChangePassword, passwords)
  expect(toast.error).toHaveBeenLastCalledWith(
    'Failed to change password: the reason'
  )

  await submit(useUpdateEmail, {
    current_password: 'typo',
    new_email: 'new@example.com',
  })
  expect(toast.error).toHaveBeenLastCalledWith(
    'Failed to update email: the reason'
  )

  await submit(useCreateChannel, {
    type: 'slack' as const,
    label: 'mine',
    webhook_url: 'https://example.com',
  })
  expect(toast.error).toHaveBeenLastCalledWith(
    'Failed to add notification channel: the reason'
  )
})

it('leaves the details of a server fault out', async () => {
  fakeBackend(() => ({ status: 500, data: { message: 'pq: deadlock' } }))

  await submit(useChangePassword, passwords)
  expect(toast.error).toHaveBeenLastCalledWith('Failed to change password')
})
