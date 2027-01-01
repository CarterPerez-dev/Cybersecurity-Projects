// ===========================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with the router and what every page needs around it
//
// That is the query client and the toasts. So far a toast only comes up when a
// lost session could not be replaced (query.config.ts). The devtools of
// TanStack Query only show up in development.
//
// Connects to:
//   main.tsx - renders it
//   routers.tsx - has the routes
//   query.config.ts - has the query client
//   toast.module.scss - has the look of a toast
// ===========================

import { QueryClientProvider } from '@tanstack/react-query'
import { ReactQueryDevtools } from '@tanstack/react-query-devtools'
import { RouterProvider } from 'react-router-dom'
import { Toaster } from 'sonner'

import { TOAST } from '@/config'
import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import toastStyles from '@/core/app/toast.module.scss'

export default function App(): React.ReactElement {
  return (
    <QueryClientProvider client={queryClient}>
      <div className="app">
        <RouterProvider router={router} />
        <Toaster
          position={TOAST.POSITION}
          duration={TOAST.DURATION}
          toastOptions={{
            unstyled: true,
            classNames: {
              toast: toastStyles.toast,
              title: toastStyles.toastTitle,
            },
          }}
        />
      </div>
      <ReactQueryDevtools initialIsOpen={false} />
    </QueryClientProvider>
  )
}
