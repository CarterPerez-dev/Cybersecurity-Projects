// ©AngelaMos | 2026
// news.ts

import type { WikiItn } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const NEWS_CAP = 50

export const useNewsStore = createFeedStore<WikiItn>({
  keyOf: (headline) => headline.slug,
  timeOf: (headline) => timestamp(headline.occurred_at),
  cap: NEWS_CAP,
})
