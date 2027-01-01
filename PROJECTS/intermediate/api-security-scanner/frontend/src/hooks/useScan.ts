// ===========================
// ©AngelaMos | 2025
// useScan.ts
//
// Hooks that load, start and delete scans
//
// A scan can take minutes. useCreateScan remembers the token it was started
// with. If the store has another one or none when the answer comes, it shows
// neither a toast nor the results.
//
// Key exports:
//   useGetScans, useGetScan - the list, and one scan
//   useCreateScan - starts a scan, then opens its results
//   useDeleteScan - deletes one, no page uses it yet
//
// Connects to:
//   ScansList.tsx, ScanResultsPage.tsx, NewScanForm.tsx - use them
//   scanService.ts, guards.ts - send the requests, and check the answers
//   authStore.ts, scanSummary.ts - have the token, and the text of a warning
// ===========================

import {
  type UseMutationResult,
  type UseQueryResult,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import type { AxiosError } from 'axios'
import { useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { SCAN_ERROR_CONTEXTS, SCAN_ERROR_MESSAGES } from '@/config/constants'
import { createApiErrorHandler } from '@/lib/errors'
import { summarizeScan } from '@/lib/scanSummary'
import { scanMutations, scanQueries, scanQueryKeys } from '@/services/scanService'
import { useAuthStore } from '@/store/authStore'
import {
  isValidCreateScanResponse,
  isValidGetScanResponse,
  isValidGetScansResponse,
} from '@/types/guards'
import type {
  CreateScanRequest,
  CreateScanResponse,
  GetScanResponse,
  GetScansResponse,
} from '@/types/scan.types'

export const useGetScans = (): UseQueryResult<GetScansResponse, AxiosError> => {
  return useQuery<GetScansResponse, AxiosError>({
    queryKey: scanQueryKeys.list(),
    queryFn: async (): Promise<GetScansResponse> => {
      const response = await scanQueries.getScans()
      if (!isValidGetScansResponse(response)) {
        throw new Error(SCAN_ERROR_MESSAGES.INVALID_GET_SCANS_RESPONSE)
      }
      return response
    },
    staleTime: 1000 * 60 * 5,
    gcTime: 1000 * 60 * 10,
  })
}

export const useGetScan = (
  id: number
): UseQueryResult<GetScanResponse, AxiosError> => {
  return useQuery<GetScanResponse, AxiosError>({
    queryKey: scanQueryKeys.detail(id),
    queryFn: async (): Promise<GetScanResponse> => {
      const response = await scanQueries.getScan(id)
      if (!isValidGetScanResponse(response)) {
        throw new Error(SCAN_ERROR_MESSAGES.INVALID_GET_SCAN_RESPONSE)
      }
      return response
    },
    staleTime: 1000 * 60 * 5,
    gcTime: 1000 * 60 * 10,
  })
}

const readToken = (): string | null => useAuthStore.getState().token

export const useCreateScan = (): UseMutationResult<
  CreateScanResponse,
  AxiosError,
  CreateScanRequest,
  string | null
> => {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const reportError = createApiErrorHandler(SCAN_ERROR_CONTEXTS.CREATE_SCAN)

  return useMutation<
    CreateScanResponse,
    AxiosError,
    CreateScanRequest,
    string | null
  >({
    mutationFn: async (data: CreateScanRequest): Promise<CreateScanResponse> => {
      const response = await scanMutations.createScan(data)
      if (!isValidCreateScanResponse(response)) {
        throw new Error(SCAN_ERROR_MESSAGES.INVALID_CREATE_SCAN_RESPONSE)
      }
      return response
    },
    onMutate: readToken,
    onSuccess: (data, _request, startedWith): void => {
      void queryClient.invalidateQueries({
        queryKey: scanQueryKeys.lists(),
      })
      if (readToken() !== startedWith) return

      const { text, tone } = summarizeScan(data.test_results)
      if (tone === 'unknown') {
        toast.warning(`Scan finished: ${text}`)
      } else {
        toast.success('Scan completed successfully!')
      }

      void navigate(`/scans/${data.id.toString()}`)
    },
    onError: (error, _request, startedWith): void => {
      if (readToken() === startedWith) reportError(error)
    },
  })
}

export const useDeleteScan = (): UseMutationResult<
  undefined,
  AxiosError,
  number
> => {
  const queryClient = useQueryClient()

  return useMutation<undefined, AxiosError, number>({
    mutationFn: async (id: number): Promise<undefined> => {
      await scanMutations.deleteScan(id)
      return undefined
    },
    onSuccess: (): void => {
      void queryClient.invalidateQueries({
        queryKey: scanQueryKeys.lists(),
      })

      toast.success('Scan deleted successfully!')
    },
    onError: createApiErrorHandler(SCAN_ERROR_CONTEXTS.DELETE_SCAN),
  })
}
