// ===========================
// ©AngelaMos | 2026
// App.tsx
//
// Root component, with what every page shares around the router
//
// Holds the query client, the router and the toasts. The look of the toasts comes
// with the class toaster. A build leaves out a module of styles if no class of it
// is used, and a style that is set inline here would win over all of them. The
// query devtools only show up in development.
//
// Connects to:
//   main.tsx, testing/app.tsx - render it, in the browser and in tests
//   query.config.ts - queryClient, the cache for the data of the API
//   routers.tsx - router, with all pages
//   toast.module.scss - colors, border and text of a toast
// ===========================

import { QueryClientProvider } from '@tanstack/react-query'
import { ReactQueryDevtools } from '@tanstack/react-query-devtools'
import { RouterProvider } from 'react-router-dom'
import { Toaster } from 'sonner'

import { queryClient } from '@/core/api'
import { router } from '@/core/app/routers'
import styles from '@/core/app/toast.module.scss'

export default function App(): React.ReactElement {
  return (
    <QueryClientProvider client={queryClient}>
      <div className="app">
        <RouterProvider router={router} />
        <Toaster
          position="top-right"
          duration={2000}
          theme="dark"
          className={styles.toaster}
        />
      </div>
      <ReactQueryDevtools initialIsOpen={false} />
    </QueryClientProvider>
  )
}
