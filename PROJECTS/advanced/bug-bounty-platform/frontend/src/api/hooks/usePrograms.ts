// ===================
// AngelaMos | 2025
// usePrograms.ts
//
// Hooks for programs, their scope and their rewards
//
// What is loaded is checked with a zod schema, the answer to a change is not. An
// address that no program can have is not asked for, because the API has a list
// behind one of them.
//
// The cache has a program under its slug, but a change only knows the ID, so
// useChangeCopy looks for it in all cached programs. It puts in only what was
// changed, because the rest of an answer can be older than what the page has. After
// every change query.config.ts loads everything again that is on the screen. A
// deletion takes the program out of the cache, and all copies that are not on the
// screen. A page shows such a copy until the new one is there, and one of a report
// to the program would stay, because there is no new one.
//
// The draft of a program or an asset is cleared here once the server has it, but not
// what somebody has typed since it was sent. The edits of a program are left to its
// page, which knows what it has sent.
//
// Key exports:
//   usePrograms, useMyPrograms, useProgram - public list, own list, one program
//   useCreateProgram, useUpdateProgram, useDeleteProgram - changes by the owner
//   useAddAsset, useDeleteAsset, useSetRewardTiers - scope and rewards
//
// Connects to:
//   program.types.ts - types, and the checks for a slug and for what is loaded
//   api.config.ts, errors.ts - the client, and the texts for errors
//   query.config.ts - NOT_LOADED, and what happens to all copies after a change
//   program.form.store.ts - the texts that are not saved yet
//   programs/index.tsx, company/programs/index.tsx - show the two lists
//   new.tsx, edit.tsx - send the changes
// ===================

import {
  type UseMutationResult,
  type UseQueryResult,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'

import {
  type Asset,
  type AssetCreate,
  isProgramSlug,
  isValidProgramDetail,
  isValidProgramList,
  type Program,
  type ProgramCreate,
  type ProgramDetail,
  type ProgramList,
  type ProgramUpdate,
  type RewardTier,
  type RewardTierCreate,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import {
  apiClient,
  createNotFound,
  getErrorMessage,
  NOT_LOADED,
} from '@/core/api'
import { useProgramFormStore } from '@/core/lib'

export const programQueries = {
  all: () => QUERY_KEYS.PROGRAMS.ALL,
  list: (page: number, size: number) => QUERY_KEYS.PROGRAMS.LIST(page, size),
  mine: (page: number, size: number) => QUERY_KEYS.PROGRAMS.MINE(page, size),
  bySlug: (slug: string) => QUERY_KEYS.PROGRAMS.BY_SLUG(slug),
} as const

const useChangeCopy = (): ((
  id: string,
  change: (program: ProgramDetail) => Partial<ProgramDetail>
) => void) => {
  const queryClient = useQueryClient()

  return (id, change) => {
    queryClient.setQueriesData<ProgramDetail>(
      { queryKey: programQueries.all() },
      (copy) => (copy?.id === id ? { ...copy, ...change(copy) } : copy),
      NOT_LOADED
    )
  }
}

const fetchPrograms = async (
  page: number,
  size: number
): Promise<ProgramList> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.PROGRAMS.LIST, {
    params: { page, size },
  })

  if (!isValidProgramList(response.data)) {
    throw new Error('Invalid program list response')
  }

  return response.data
}

export const usePrograms = (
  page: number = 1,
  size: number = 20
): UseQueryResult<ProgramList, Error> => {
  return useQuery({
    queryKey: programQueries.list(page, size),
    queryFn: () => fetchPrograms(page, size),
  })
}

const fetchMyPrograms = async (
  page: number,
  size: number
): Promise<ProgramList> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.PROGRAMS.MINE, {
    params: { page, size },
  })

  if (!isValidProgramList(response.data)) {
    throw new Error('Invalid program list response')
  }

  return response.data
}

export const useMyPrograms = (
  page: number = 1,
  size: number = 20
): UseQueryResult<ProgramList, Error> => {
  return useQuery({
    queryKey: programQueries.mine(page, size),
    queryFn: () => fetchMyPrograms(page, size),
  })
}

const fetchProgramBySlug = async (slug: string): Promise<ProgramDetail> => {
  if (!isProgramSlug(slug)) throw createNotFound('Program')

  const response = await apiClient.get<unknown>(
    API_ENDPOINTS.PROGRAMS.BY_SLUG(slug)
  )

  if (!isValidProgramDetail(response.data)) {
    throw new Error('Invalid program detail response')
  }

  return response.data
}

export const useProgram = (
  slug: string
): UseQueryResult<ProgramDetail, Error> => {
  return useQuery({
    queryKey: programQueries.bySlug(slug),
    queryFn: () => fetchProgramBySlug(slug),
  })
}

const createProgram = async (data: ProgramCreate): Promise<Program> => {
  const response = await apiClient.post<Program>(
    API_ENDPOINTS.PROGRAMS.CREATE,
    data
  )
  return response.data
}

export const useCreateProgram = (): UseMutationResult<
  Program,
  Error,
  ProgramCreate
> => {
  const clearDraft = useProgramFormStore((s) => s.clearForm)

  return useMutation({
    mutationFn: createProgram,
    onMutate: () => useProgramFormStore.getState(),
    onSuccess: (newProgram, _, sent) => {
      clearDraft(sent)

      toast.success(`Program "${newProgram.name}" created successfully`)
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to create program'))
    },
  })
}

interface UpdateProgramParams {
  id: string
  data: ProgramUpdate
}

const updateProgram = async ({
  id,
  data,
}: UpdateProgramParams): Promise<Program> => {
  const response = await apiClient.patch<Program>(
    API_ENDPOINTS.PROGRAMS.BY_ID(id),
    data
  )
  return response.data
}

export const useUpdateProgram = (): UseMutationResult<
  Program,
  Error,
  UpdateProgramParams
> => {
  const changeCopy = useChangeCopy()

  return useMutation({
    mutationFn: updateProgram,
    onSuccess: (updatedProgram, { id, data }) => {
      changeCopy(id, () => data)

      toast.success(`Program "${updatedProgram.name}" updated successfully`)
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to update program'))
    },
  })
}

const deleteProgram = async (id: string): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.PROGRAMS.BY_ID(id))
}

export const useDeleteProgram = (): UseMutationResult<void, Error, string> => {
  const queryClient = useQueryClient()
  const forgetProgram = useProgramFormStore((s) => s.forgetProgram)

  return useMutation({
    mutationFn: deleteProgram,
    onSuccess: (_, id) => {
      forgetProgram(id)

      queryClient.removeQueries({ type: 'inactive' })
      queryClient.removeQueries({
        predicate: ({ state }) =>
          (state.data as ProgramDetail | undefined)?.id === id,
      })

      toast.success('Program deleted successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to delete program'))
    },
  })
}

const addAsset = async ({
  programId,
  data,
}: {
  programId: string
  data: AssetCreate
}): Promise<Asset> => {
  const response = await apiClient.post<Asset>(
    API_ENDPOINTS.PROGRAMS.ASSETS(programId),
    data
  )
  return response.data
}

export const useAddAsset = (): UseMutationResult<
  Asset,
  Error,
  { programId: string; data: AssetCreate }
> => {
  const changeCopy = useChangeCopy()
  const clearDraft = useProgramFormStore((s) => s.clearAsset)

  return useMutation({
    mutationFn: addAsset,
    onMutate: ({ programId }) => useProgramFormStore.getState().assets[programId],
    onSuccess: (newAsset, { programId }, sent) => {
      changeCopy(programId, ({ assets }) => ({
        assets: [...assets.filter(({ id }) => id !== newAsset.id), newAsset],
      }))
      clearDraft(programId, sent)

      toast.success('Asset added successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to add asset'))
    },
  })
}

const deleteAsset = async ({
  programId,
  assetId,
}: {
  programId: string
  assetId: string
}): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.PROGRAMS.ASSET(programId, assetId))
}

export const useDeleteAsset = (): UseMutationResult<
  void,
  Error,
  { programId: string; assetId: string }
> => {
  const changeCopy = useChangeCopy()

  return useMutation({
    mutationFn: deleteAsset,
    onSuccess: (_, { programId, assetId }) => {
      changeCopy(programId, ({ assets }) => ({
        assets: assets.filter(({ id }) => id !== assetId),
      }))

      toast.success('Asset deleted successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to delete asset'))
    },
  })
}

const setRewardTiers = async ({
  programId,
  tiers,
}: {
  programId: string
  tiers: RewardTierCreate[]
}): Promise<RewardTier[]> => {
  const response = await apiClient.put<RewardTier[]>(
    API_ENDPOINTS.PROGRAMS.REWARDS(programId),
    tiers
  )
  return response.data
}

export const useSetRewardTiers = (): UseMutationResult<
  RewardTier[],
  Error,
  { programId: string; tiers: RewardTierCreate[] }
> => {
  const changeCopy = useChangeCopy()

  return useMutation({
    mutationFn: setRewardTiers,
    onSuccess: (updatedTiers, { programId }) => {
      changeCopy(programId, () => ({ reward_tiers: updatedTiers }))

      toast.success('Reward tiers updated successfully')
    },
    onError: (error) => {
      toast.error(getErrorMessage(error, 'Failed to update reward tiers'))
    },
  })
}
