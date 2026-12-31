// ===================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with the router and what every page needs around it
//
// That is the query client and the toasts, in which query.config.ts reports
// failed requests. The devtools of TanStack Query only show up in development.
//
// Connects to:
//   main.tsx - renders it
//   routers.tsx - has the pages
//   query.config.ts - has the query client
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { ReactQueryDevtools } from '@tanstack/react-query-devtools'
import { RouterProvider } from 'react-router-dom'
import { Toaster } from 'sonner'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'

export default function App(): React.ReactElement {
  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
      <Toaster />
      <ReactQueryDevtools initialIsOpen={false} />
    </QueryClientProvider>
  )
}
