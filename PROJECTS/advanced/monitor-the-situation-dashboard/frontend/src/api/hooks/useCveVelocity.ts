// ===================
// ©AngelaMos | 2026
// useCveVelocity.ts
//
// Hook that returns how many CVEs were published in each of the last 24 hours
//
// The numbers come from /v1/intel/cves/velocity, oldest hour first, and are
// loaded again every minute. Until they are there, the hook returns undefined.
//
// Connects to:
//   cve.types.ts - cveVelocitySchema checks the answer
//   CVEVelocityPanel.tsx - shows them as three counters and as a line
// ===================

import { useQuery } from '@tanstack/react-query'
import { cveVelocitySchema } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export function useCveVelocity(): number[] | undefined {
  const { data } = useQuery({
    queryKey: QUERY_KEYS.INTEL.CVE_VELOCITY(),
    queryFn: async (): Promise<number[]> => {
      const res = await apiClient.get<unknown>(API_ENDPOINTS.INTEL.CVE_VELOCITY)
      return cveVelocitySchema.parse(res.data).hourly
    },
    ...QUERY_STRATEGIES.status,
  })
  return data
}
