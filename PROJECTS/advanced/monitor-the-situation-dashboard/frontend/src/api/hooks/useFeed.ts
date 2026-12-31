// ===================
// ©AngelaMos | 2026
// useFeed.ts
//
// Hook behind the panels that show a list, such as CVEs or earthquakes
//
// The rows reach a store in two ways, as events and as a list over REST. This
// hook loads the list when a panel opens and again every five minutes, which
// also brings changes without an event, such as a new EPSS score. Rows of the
// list that do not have the expected format are left out.
//
// Key exports:
//   useFeed - Loads the list into a store and returns what is in there
//   FeedData - Type of the result
//
// Connects to:
//   feed.ts - load() of a store merges the list with the events
//   query.config.ts - QUERY_STRATEGIES.feed says when the list is loaded again
//   useKevData.ts and six more hooks - call it for their feed
// ===================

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
