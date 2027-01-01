// ===========================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with what every page shares around the router
//
// Holds the query client, the router and the toasts. The colors and the border
// of a toast are set inline here, which wins over the ones in
// toast.module.scss. The query devtools only show up in development.
//
// Connects to:
//   main.tsx, testing/app.tsx - render it, in the browser and in tests
//   query.config.ts - queryClient, the cache for the data of the API
//   routers.tsx - router, with all pages
//   toast.module.scss - the other styles of a toast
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
