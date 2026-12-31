// ===================
// ©AngelaMos | 2026
// useDeleteToken.ts
//
// Hook that deletes a token and its events with DELETE /api/m/{manageId}
//
// Only the manage ID works. The view ID in the link of an alert opens the page,
// but gets a 404 here. Afterwards every cached page of the token is dropped.
//
// Connects to:
//   index.tsx (manage) - calls it in the section for deleting
//   client.ts - apiDelete() sends the request
//   useManageToken.ts - says where the token is, in the API and in the cache
// ===================

import { useMutation, useQueryClient } from '@tanstack/react-query'
import { apiDelete } from '../client'
import { managePath, manageQueryKey } from './useManageToken'

export function useDeleteToken() {
  const queryClient = useQueryClient()
  return useMutation<void, Error, string>({
    mutationFn: (manageId) => apiDelete(managePath(manageId)),
    onSuccess: (_data, manageId) => {
      queryClient.removeQueries({ queryKey: manageQueryKey(manageId) })
    },
  })
}
