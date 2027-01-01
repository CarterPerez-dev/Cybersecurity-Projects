// ===========================
// ©AngelaMos | 2025
// queryClient.ts
//
// TanStack Query client configuration
//
// A failed query is sent once more, unless the server refused it, and a failed
// mutation is not. What was loaded counts as fresh for five minutes. Requests are
// also sent while the browser is offline, because the API can be on the same
// machine. The cache does not know whose data it has, so it must be emptied
// whenever the login changes.
//
// Connects to:
//   App.tsx - gives the client to all components
//   authStore.ts - empties the cache at every login and logout
//   errors.ts - isRefusal()
//   useScan.ts - has the queries and mutations that follow these rules
// ===========================

import { QueryClient } from '@tanstack/react-query'
import { isRefusal } from '@/lib/errors'

const ONE_MINUTE_MS = 60 * 1000

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      networkMode: 'always',
      retry: (failures, error) => failures < 1 && !isRefusal(error),
      refetchOnWindowFocus: false,
      refetchOnReconnect: true,
      staleTime: 5 * ONE_MINUTE_MS,
      gcTime: 10 * ONE_MINUTE_MS,
    },
    mutations: {
      networkMode: 'always',
      retry: false,
    },
  },
})
