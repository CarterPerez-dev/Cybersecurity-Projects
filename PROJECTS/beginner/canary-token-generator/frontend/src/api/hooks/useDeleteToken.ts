// ===================
// ©AngelaMos | 2026
// useDeleteToken.ts
//
// Hook that deletes a token and its events with DELETE /api/m/{manageId}
//
// Only the manage ID works. The view ID in the link of an alert opens the page,
// but gets a 404 here. Afterwards every cached page of the token is dropped,
// for which MANAGE_KEY_PREFIX has to be the same as in useManageToken.ts.
//
// Connects to:
//   index.tsx (manage) - calls it in the section for deleting
//   client.ts - apiDelete() sends the request
// ===================

import { useMutation, useQueryClient } from '@tanstack/react-query'
import { apiDelete } from '../client'

const MANAGE_PATH_PREFIX = '/m/'
const MANAGE_KEY_PREFIX = ['canary', 'manage'] as const

export function useDeleteToken() {
  const queryClient = useQueryClient()
  return useMutation<void, Error, string>({
    mutationFn: (manageId) =>
      apiDelete(`${MANAGE_PATH_PREFIX}${encodeURIComponent(manageId)}`),
    onSuccess: (_data, manageId) => {
      queryClient.removeQueries({
        queryKey: [...MANAGE_KEY_PREFIX, manageId],
      })
    },
  })
}
