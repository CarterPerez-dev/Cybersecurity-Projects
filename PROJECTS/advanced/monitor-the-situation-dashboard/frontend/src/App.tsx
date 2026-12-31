// ===================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with the router and what every page needs around it
//
// That is the query client and the toasts, which disappear after 2.5 seconds. In
// development, the devtools of TanStack Query are there as well.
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
      <Toaster
        position="top-right"
        duration={2500}
        theme="dark"
        toastOptions={{
          style: {
            background: 'var(--bg-panel)',
            border: '1px solid var(--fg-4)',
            color: 'var(--fg-1)',
            borderRadius: 0,
            fontFamily: 'var(--font-sans)',
            fontSize: 'var(--type-body)',
          },
        }}
      />
      <ReactQueryDevtools initialIsOpen={false} />
    </QueryClientProvider>
  )
}
