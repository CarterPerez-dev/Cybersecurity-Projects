// ===========================
// ©AngelaMos | 2025
// scanService.ts
//
// Requests for scans, and the keys of scans in the query cache
//
// getScans() does not ask for a page, so the backend sends the latest 100, and
// the list has no older ones. A key begins with the key of its group, so
// invalidating lists() reaches list() but not detail().
//
// Key exports:
//   scanQueries - getScans() and getScan()
//   scanMutations - createScan() and deleteScan()
//   scanQueryKeys - keys for the list and for every single scan
//
// Connects to:
//   useScan.ts - uses all three
//   api.ts - sends the requests
//   constants.ts, scan.types.ts - SCAN_ENDPOINTS, and the types
//   scans.py, config.py - the routes, and DEFAULT_PAGINATION_LIMIT
// ===========================

import { SCAN_ENDPOINTS } from '@/config/constants'
import { api } from '@/lib/api'
import type {
  CreateScanRequest,
  CreateScanResponse,
  GetScanResponse,
  GetScansResponse,
} from '@/types/scan.types'

export const scanQueryKeys = {
  all: ['scans'] as const,

  lists: () => [...scanQueryKeys.all, 'list'] as const,
  list: () => [...scanQueryKeys.lists()] as const,

  details: () => [...scanQueryKeys.all, 'detail'] as const,
  detail: (id: number) => [...scanQueryKeys.details(), id] as const,
} as const

export const scanQueries = {
  getScans: async (): Promise<GetScansResponse> => {
    return api.get<GetScansResponse>(SCAN_ENDPOINTS.LIST)
  },

  getScan: async (id: number): Promise<GetScanResponse> => {
    return api.get<GetScanResponse>(SCAN_ENDPOINTS.GET(id))
  },
}

export const scanMutations = {
  createScan: async (data: CreateScanRequest): Promise<CreateScanResponse> => {
    return api.post<CreateScanResponse>(SCAN_ENDPOINTS.CREATE, data)
  },

  deleteScan: async (id: number): Promise<void> => {
    await api.delete<undefined>(SCAN_ENDPOINTS.DELETE(id))
  },
}
