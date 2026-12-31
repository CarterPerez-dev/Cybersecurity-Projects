// ===================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with the router and what every page needs around it
//
// That is the cache for the data of the API, and the place for toasts. A toast
// appears when a refresh fails and the page keeps its old data.
//
// Connects to:
//   main.tsx - renders it
//   router.tsx - has the pages
//   query.config.ts - has the cache, and raises the toasts
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from 'react-router-dom'
import { Toaster } from 'sonner'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/router'

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
      <Toaster position="bottom-right" theme="dark" richColors />
    </QueryClientProvider>
  )
}
