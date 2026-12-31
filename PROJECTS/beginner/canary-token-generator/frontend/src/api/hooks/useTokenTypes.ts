// ===================
// ©AngelaMos | 2026
// useTokenTypes.ts
//
// Hook that loads the token types for the form from GET /api/tokens/types
//
// The list never counts as old, because the backend only changes it when it
// starts with another setting for the MySQL decoy.
//
// Connects to:
//   index.tsx (landing) - passes the list on to the cards
//   client.ts - apiGet() sends the request
//   token.ts - has the schema of the list
//   query.config.ts - has the strategy static
// ===================

import { useQuery } from '@tanstack/react-query'
import { QUERY_STRATEGIES } from '@/core/api'
import { apiGet } from '../client'
import { typeDescriptorListSchema } from '../types/token'

const TOKEN_TYPES_PATH = '/tokens/types'
const TOKEN_TYPES_KEY = ['canary', 'token-types'] as const

export function useTokenTypes() {
  return useQuery({
    queryKey: TOKEN_TYPES_KEY,
    queryFn: () => apiGet(TOKEN_TYPES_PATH, typeDescriptorListSchema),
    ...QUERY_STRATEGIES.static,
  })
}
