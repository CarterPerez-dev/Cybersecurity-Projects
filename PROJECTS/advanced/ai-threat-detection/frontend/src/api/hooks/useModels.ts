// ===================
// © AngelaMos | 2026
// useModels.ts
//
// TanStack Query hooks for model status and retraining
//
// useModelStatus fetches API_ENDPOINTS.MODELS.STATUS and
// validates the response through ModelStatusSchema. It uses
// the frequent query strategy, because somebody else can
// start a retrain as well, and asks more often while one is
// running, so that its result shows up. useRetrain posts to
// API_ENDPOINTS.MODELS.RETRAIN, validates through
// RetrainResponseSchema, and shows a Sonner success toast.
// Whatever the answer was, it is pending until the status has
// been asked again. A refusal can mean that a retrain runs
// that the page does not know of. Connects to
// api/types/models.types, core/api, config, pages/models
// ===================

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import type { ModelStatus, RetrainResponse } from '@/api/types'
import { ModelStatusSchema, RetrainResponseSchema } from '@/api/types'
import { API_ENDPOINTS, QUERY_CONFIG, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export function useModelStatus() {
  return useQuery<ModelStatus>({
    queryKey: QUERY_KEYS.MODELS.STATUS(),
    queryFn: async () => {
      const { data } = await apiClient.get<unknown>(API_ENDPOINTS.MODELS.STATUS)
      return ModelStatusSchema.parse(data)
    },
    ...QUERY_STRATEGIES.frequent,
    refetchInterval: ({ state }) =>
      state.data?.last_retrain?.state === 'running'
        ? QUERY_CONFIG.POLL_INTERVAL.RETRAIN
        : QUERY_STRATEGIES.frequent.refetchInterval,
  })
}

export function useRetrain() {
  const queryClient = useQueryClient()

  return useMutation<RetrainResponse>({
    mutationFn: async () => {
      const { data } = await apiClient.post<unknown>(API_ENDPOINTS.MODELS.RETRAIN)
      return RetrainResponseSchema.parse(data)
    },
    onSuccess: () => {
      toast.success('Retraining started')
    },
    onSettled: () =>
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.MODELS.ALL }),
  })
}
