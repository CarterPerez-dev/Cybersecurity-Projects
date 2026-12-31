// ===========================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with the router and what every page needs around it
//
// That is the query client, and the toasts for a submission that failed and for
// data that could not be loaded again. The look of a toast is set here, and the
// imported toast.module.scss has no rules. The devtools of TanStack Query only
// show up in development.
//
// Connects to:
//   main.tsx, App.test.tsx - render it, for the browser and for the tests
//   routers.tsx - has the pages
//   query.config.ts - has the query client, and triggers the toasts
// ===========================

import { QueryClientProvider } from '@tanstack/react-query'
import { ReactQueryDevtools } from '@tanstack/react-query-devtools'
import { RouterProvider } from 'react-router-dom'
import { Toaster } from 'sonner'

import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import '@/core/app/toast.module.scss'

export default function App(): React.ReactElement {
  return (
    <QueryClientProvider client={queryClient}>
      <div className="app">
        <RouterProvider router={router} />
        <Toaster
          position="top-right"
          duration={2000}
          theme="dark"
          toastOptions={{
            style: {
              background: 'hsl(0, 0%, 12.2%)',
              border: '1px solid hsl(0, 0%, 18%)',
              color: 'hsl(0, 0%, 98%)',
            },
          }}
        />
      </div>
      <ReactQueryDevtools initialIsOpen={false} />
    </QueryClientProvider>
  )
}
