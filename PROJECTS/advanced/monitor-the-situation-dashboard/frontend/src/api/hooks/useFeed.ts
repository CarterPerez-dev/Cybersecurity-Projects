// ©AngelaMos | 2026
// useFeed.ts

import { useQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'
import type { FeedStore } from '@/stores/feed'

interface FeedSource<T> {
  useStore: FeedStore<T>
  queryKey: readonly string[]
  endpoint: string
  limit: number
  isValid: (row: unknown) => row is T
}

export interface FeedData<T> {
  items: T[]
}

// Some changes come without an event, such as a new EPSS score or the cause of
// an outage, so the rows are loaded again from time to time.
export function useFeed<T>({
  useStore,
  queryKey,
  endpoint,
  limit,
  isValid,
}: FeedSource<T>): FeedData<T> {
  const items = useStore((s) => s.items)
  const merge = useStore((s) => s.merge)

  const { data } = useQuery({
    queryKey,
    queryFn: async (): Promise<T[]> => {
      const res = await apiClient.get<unknown>(endpoint, { params: { limit } })
      return Array.isArray(res.data) ? res.data.filter(isValid) : []
    },
    ...QUERY_STRATEGIES.feed,
  })

  useEffect(() => {
    if (data) merge(data)
  }, [data, merge])

  return { items }
}
