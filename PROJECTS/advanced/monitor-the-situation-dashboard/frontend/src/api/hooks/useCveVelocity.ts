// ©AngelaMos | 2026
// useCveVelocity.ts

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
