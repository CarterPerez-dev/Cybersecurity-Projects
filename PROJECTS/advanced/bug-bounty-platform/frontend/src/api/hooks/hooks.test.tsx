// ===================
// © AngelaMos | 2026
// hooks.test.tsx
//
// Tests for what every change has in common, whatever the server says to it
//
// CHANGES has the hooks that send a change, each with an answer that it takes.
// Login and logout are not in the list, because they treat errors in their own way.
// COPIES has a copy of each kind. None of them is on a page here, so nothing is
// loaded again and the marks stay. A new hook or a new kind of copy has to be added
// by hand.
//
// Tests:
//   The reason for a refusal is shown, in a toast of its own
//   Every change makes the copies of all kinds obsolete, also if its answer is lost
//   A copy that was read before the change and arrives after it is not kept
//   The copy of what was changed has the change at once, and nothing that is older
//   Nothing is asked for once the user has logged out
//
// Connects to:
//   useAdmin.ts, useAuth.ts, usePrograms.ts, useReports.ts, useUsers.ts - tested
//   query.config.ts - queryClient, whose mutation cache does it for all hooks
//   copies.test.tsx - tests what the pages show after a change
//   testing/app.tsx - serve answers in place of the backend
// ===================
// @vitest-environment jsdom

import { QueryClientProvider } from '@tanstack/react-query'
import { renderHook, waitFor } from '@testing-library/react'
import { toast } from 'sonner'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as hooks from '@/api/hooks'
import { HTTP_STATUS, QUERY_KEYS } from '@/config'
import { NOT_LOADED, queryClient } from '@/core/api'
import {
  type ApiReply,
  createProgramRow,
  createReportRow,
  createUser,
  holdAnswer,
  listPage,
  loseAnswer,
  serve,
  signIn,
} from '@/testing/app'

const REASON = 'Somebody else was faster'

const TARGET = {
  id: '1',
  programId: '1',
  assetId: '1',
  reportId: '1',
}

type Mutation = () => { mutateAsync: (variables: never) => Promise<unknown> }

const CHANGES: [Mutation, object][] = [
  [hooks.useRegister, createUser(1)],
  [hooks.useUpdateProfile, createUser(1)],
  [hooks.useChangePassword, {}],
  [hooks.useCreateProgram, {}],
  [hooks.useUpdateProgram, {}],
  [hooks.useDeleteProgram, {}],
  [hooks.useAddAsset, {}],
  [hooks.useDeleteAsset, {}],
  [hooks.useSetRewardTiers, {}],
  [hooks.useSubmitReport, {}],
  [hooks.useUpdateReport, {}],
  [hooks.useTriageReport, {}],
  [hooks.useAddComment, {}],
  [hooks.useAdminCreateUser, createUser(1)],
  [hooks.useAdminUpdateUser, createUser(1)],
  [hooks.useAdminDeleteUser, {}],
  [hooks.useAdminUpdateProgram, createProgramRow(1)],
  [hooks.useAdminDeleteProgram, {}],
  [hooks.useAdminUpdateReport, createReportRow(1)],
]

const COPIES = [
  QUERY_KEYS.USERS.ME('another-one'),
  QUERY_KEYS.PROGRAMS.LIST(1, 20),
  QUERY_KEYS.PROGRAMS.MINE(2, 20),
  QUERY_KEYS.PROGRAMS.BY_SLUG('another-one'),
  QUERY_KEYS.REPORTS.LIST(1, 20),
  QUERY_KEYS.REPORTS.INBOX(2, 20),
  QUERY_KEYS.REPORTS.STATS(),
  QUERY_KEYS.REPORTS.BY_ID('another-one'),
  QUERY_KEYS.REPORTS.COMMENT_PAGE('another-one', 2),
  QUERY_KEYS.ADMIN.STATS(),
  QUERY_KEYS.ADMIN.USERS(1, 20),
  QUERY_KEYS.ADMIN.PROGRAMS(2, 20),
  QUERY_KEYS.ADMIN.REPORTS(1, 20, 'new'),
]
const COPY = { items: [] }

const wrapper = ({
  children,
}: {
  children: React.ReactNode
}): React.ReactElement => (
  <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
)

const send = (mutation: Mutation, data = {}): Promise<unknown> => {
  const { result } = renderHook(mutation, { wrapper })
  return result.current.mutateAsync({ ...TARGET, data } as never)
}

const findUpToDate = (): unknown[] =>
  COPIES.filter(
    (queryKey) =>
      queryClient.getQueryCache().find({ queryKey })?.isStale() === false
  )

const testCopies = (change: () => Promise<unknown>): void => {
  beforeEach(() => {
    signIn()
  })

  it('makes the copies of all kinds obsolete', async () => {
    for (const queryKey of COPIES) queryClient.setQueryData(queryKey, COPY)
    expect(findUpToDate()).toEqual(COPIES)

    await change()

    expect(findUpToDate()).toEqual([])
  })

  it.each([
    ['the first one', undefined],
    ['another one', COPY],
  ])('keeps no copy from before it that arrives later (%s)', async (_, copy) => {
    const slowLine = holdAnswer()
    for (const queryKey of COPIES) {
      queryClient.setQueryData(queryKey, copy)
      queryClient.prefetchQuery({
        queryKey,
        queryFn: () => slowLine.isGiven.then(() => COPY),
      })
    }
    expect(queryClient.isFetching()).toBe(COPIES.length)

    await change()
    slowLine.give()

    await waitFor(() => expect(queryClient.isFetching()).toBe(0))
    expect(findUpToDate()).toEqual([])
  })
}

describe.each(CHANGES.map(([mutation, data]) => [mutation.name, mutation, data]))(
  'change by %s',
  (_, mutation, data) => {
    testCopies(() => {
      serve(() => ({ data }))
      return send(mutation)
    })
  }
)

describe.each<[string, () => ApiReply]>([
  ['refused', () => ({ status: HTTP_STATUS.CONFLICT })],
  ['lost', loseAnswer],
])('change whose answer is %s', (_, reply) => {
  testCopies(() => {
    serve(reply)
    return expect(send(hooks.useAddComment)).rejects.toThrow()
  })
})

describe('copy of what was changed', () => {
  const assets = [{ id: TARGET.assetId }]
  const copy = {
    id: TARGET.id,
    title: 'Newer than the answer',
    text: 'Old',
    assets,
    reward_tiers: [],
  }
  const sent = { text: 'New' }
  const answer = { ...copy, ...sent, title: 'Older than the copy' }
  const addition = { id: '2' }

  const PROGRAM = QUERY_KEYS.PROGRAMS.BY_SLUG('acme')
  const REPORT = QUERY_KEYS.REPORTS.BY_ID(TARGET.id)
  const NEIGHBOR = QUERY_KEYS.PROGRAMS.BY_SLUG('another-one')
  const neighbor = { ...copy, id: '3' }

  const CHANGED: [Mutation, readonly unknown[], unknown, object][] = [
    [hooks.useUpdateProgram, PROGRAM, answer, sent],
    [hooks.useAddAsset, PROGRAM, addition, { assets: [...assets, addition] }],
    [hooks.useDeleteAsset, PROGRAM, null, { assets: [] }],
    [hooks.useSetRewardTiers, PROGRAM, [addition], { reward_tiers: [addition] }],
    [hooks.useUpdateReport, REPORT, answer, sent],
    [hooks.useTriageReport, REPORT, answer, sent],
  ]

  it.each(CHANGED.map((change) => [change[0].name, ...change] as const))(
    'has the change by %s and nothing else, and does not count as loaded',
    async (_, mutation, queryKey, data, changes) => {
      signIn()
      serve(() => ({ data }))
      queryClient.setQueryData(queryKey, copy)
      queryClient.setQueryData(NEIGHBOR, neighbor)

      await send(mutation, sent)

      expect(queryClient.getQueryData(queryKey)).toEqual({ ...copy, ...changes })
      expect(queryClient.getQueryData(NEIGHBOR)).toEqual(neighbor)
      expect(queryClient.getQueryState(queryKey)?.dataUpdatedAt).toBe(
        NOT_LOADED.updatedAt
      )
    }
  )

  it('has the new name of the user and nothing else of the answer', async () => {
    const user = createUser(1)
    const change = { full_name: 'New Name' }
    const queryKey = QUERY_KEYS.USERS.ME(user.id)
    signIn()
    serve(() => ({ data: { ...user, ...change, is_verified: true } }))
    queryClient.setQueryData(queryKey, user)
    const { result } = renderHook(hooks.useUpdateProfile, { wrapper })

    await result.current.mutateAsync(change)

    expect(queryClient.getQueryData(queryKey)).toEqual({ ...user, ...change })
    expect(queryClient.getQueryState(queryKey)?.dataUpdatedAt).toBe(
      NOT_LOADED.updatedAt
    )
  })
})

describe('refused change', () => {
  const mutations = [hooks.useLogoutAll, ...CHANGES.map(([mutation]) => mutation)]

  it.each(mutations.map((mutation) => [mutation.name, mutation]))(
    'of %s is explained',
    async (_, mutation) => {
      const shown = vi.spyOn(toast, 'error')
      serve(() => ({ status: HTTP_STATUS.CONFLICT, data: { detail: REASON } }))

      await expect(send(mutation)).rejects.toThrow()

      expect(shown).toHaveBeenCalledExactlyOnceWith(
        expect.stringMatching(new RegExp(`^Failed to .+: ${REASON}$`))
      )
      shown.mockRestore()
    }
  )
})

describe('logout', () => {
  it.each([
    ['this device', hooks.useLogout],
    ['all devices', hooks.useLogoutAll],
  ])(
    'from %s asks for nothing that is still on the screen',
    async (_, useAnyLogout) => {
      const asked: string[] = []
      signIn()
      serve(({ method, url, params }) => {
        if (method !== 'GET') return { data: { revoked_sessions: 1 } }
        asked.push(url)
        return listPage([], params)
      })
      const { result } = renderHook(
        () => ({ list: hooks.useMyReports(), logout: useAnyLogout() }),
        { wrapper }
      )
      await waitFor(() => expect(result.current.list.isSuccess).toBe(true))

      await result.current.logout.mutateAsync()

      expect(queryClient.isFetching()).toBe(0)
      expect(asked).toHaveLength(1)
    }
  )
})
