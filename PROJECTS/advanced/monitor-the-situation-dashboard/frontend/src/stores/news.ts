// ===================
// ©AngelaMos | 2026
// news.ts
//
// Store for up to 50 headlines from Wikipedia, with the latest one first
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useNewsData.ts - loads the list into it
//   lifecycle.ts - adds new headlines, and shows the first one in the ticker
// ===================

import type { WikiItn } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const NEWS_CAP = 50

export const useNewsStore = createFeedStore<WikiItn>({
  keyOf: (headline) => headline.id,
  timeOf: (headline) => timestamp(headline.occurred_at),
  cap: NEWS_CAP,
})
