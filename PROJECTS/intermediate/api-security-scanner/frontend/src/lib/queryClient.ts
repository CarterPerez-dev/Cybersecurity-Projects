// ===========================
// ©AngelaMos | 2025
// queryClient.ts
//
// TanStack Query client configuration
//
// A failed query is sent once more, a failed mutation is not. What was loaded
// counts as fresh for five minutes. The cache does not know whose data it has,
// so it must be emptied whenever the login changes.
//
// Connects to:
//   App.tsx - gives the client to all components
//   authStore.ts - empties the cache at every login and logout
//   useScan.ts - sets the five minutes itself, a change here does not reach it
// ===========================

import { QueryClient } from '@tanstack/react-query'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      staleTime: 5 * 60 * 1000,
    },
    mutations: {
      retry: false,
    },
  },
})
