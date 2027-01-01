// ===================
// ©AngelaMos | 2026
// useSensors.ts
//
// Hook that loads the sensor behind the API, which no page does so far
//
// The answer is a list, but it always has exactly one entry. The backend
// describes itself there, from its configuration. Other sensors that share its
// database are missing, because it does not read the sensors table.
//
// Connects to:
//   sensor.types.ts - has the type of a sensor
//   config.ts, query.config.ts - have the path, the keys and the strategy
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type { ApiResponse, SensorInfo } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export const sensorQueries = {
  all: () => QUERY_KEYS.SENSORS.ALL,
  list: () => QUERY_KEYS.SENSORS.LIST(),
} as const

export const useSensors = (): UseQueryResult<SensorInfo[], Error> => {
  return useQuery({
    queryKey: sensorQueries.list(),
    queryFn: async () => {
      const response = await apiClient.get<ApiResponse<SensorInfo[]>>(
        API_ENDPOINTS.SENSORS.LIST
      )
      return response.data.data
    },
    ...QUERY_STRATEGIES.static,
  })
}
