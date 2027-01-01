// ===================
// © AngelaMos | 2026
// hooks.test.tsx
//
// Test that every change the server refuses is explained
//
// Each hook in MUTATIONS sends one change to an API that answers 409 with a
// reason, and has to show exactly one toast with that reason. Login and logout
// are not in the list, because they treat errors in their own way. A new hook
// has to be added by hand.
//
// Tests:
//   All hooks that change something, apart from login and logout
//
// Connects to:
//   useAdmin.ts, useAuth.ts, usePrograms.ts, useReports.ts, useUsers.ts - tested
//   query.config.ts - queryClient, which the hooks need around them
//   testing/app.tsx - serve answers in place of the backend
// ===================
// @vitest-environment jsdom

import { QueryClientProvider } from '@tanstack/react-query'
import { renderHook } from '@testing-library/react'
import { toast } from 'sonner'
import { describe, expect, it, vi } from 'vitest'
import * as hooks from '@/api/hooks'
import { HTTP_STATUS } from '@/config'
import { queryClient } from '@/core/api'
import { serve } from '@/testing/app'

const REASON = 'Somebody else was faster'

const TARGET = { id: '1', programId: '1', assetId: '1', reportId: '1', data: {} }

type Mutation = () => { mutateAsync: (variables: never) => Promise<unknown> }

const MUTATIONS: Mutation[] = [
  hooks.useRegister,
  hooks.useUpdateProfile,
  hooks.useChangePassword,
  hooks.useLogoutAll,
  hooks.useCreateProgram,
  hooks.useUpdateProgram,
  hooks.useDeleteProgram,
  hooks.useAddAsset,
  hooks.useDeleteAsset,
  hooks.useSetRewardTiers,
  hooks.useSubmitReport,
  hooks.useUpdateReport,
  hooks.useTriageReport,
  hooks.useAddComment,
  hooks.useAdminCreateUser,
  hooks.useAdminUpdateUser,
  hooks.useAdminDeleteUser,
  hooks.useAdminUpdateProgram,
  hooks.useAdminDeleteProgram,
  hooks.useAdminUpdateReport,
]

describe('refused change', () => {
  it.each(MUTATIONS.map((mutation) => [mutation.name, mutation]))(
    'of %s is explained',
    async (_, mutation) => {
      const shown = vi.spyOn(toast, 'error')
      serve(() => ({ status: HTTP_STATUS.CONFLICT, data: { detail: REASON } }))
      const { result } = renderHook(mutation, {
        wrapper: ({ children }) => (
          <QueryClientProvider client={queryClient}>
            {children}
          </QueryClientProvider>
        ),
      })

      await expect(result.current.mutateAsync(TARGET as never)).rejects.toThrow()

      expect(shown).toHaveBeenCalledExactlyOnceWith(
        expect.stringMatching(new RegExp(`^Failed to .+: ${REASON}$`))
      )
      shown.mockRestore()
    }
  )
})
