// ©AngelaMos | 2026
// useFeed.ts

import { useQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { z } from 'zod'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'
import type { FeedList, FeedStore } from '@/stores/feed'

const answerSchema = z.array(z.unknown())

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
  const load = useStore((s) => s.load)

  const { data: list } = useQuery({
    queryKey,
    queryFn: async (): Promise<FeedList<T>> => {
      const requestedAt = Date.now()
      const res = await apiClient.get<unknown>(endpoint, { params: { limit } })
      const rows = answerSchema.parse(res.data)
      return {
        rows: rows.filter(isValid),
        isWhole: rows.length < limit,
        requestedAt,
      }
    },
    ...QUERY_STRATEGIES.feed,
  })

  useEffect(() => {
    if (list) load(list)
  }, [list, load])

  return { items }
}
