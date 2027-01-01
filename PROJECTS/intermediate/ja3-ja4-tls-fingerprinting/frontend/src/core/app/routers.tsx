// ===================
// ©AngelaMos | 2026
// routers.tsx
//
// Routes of the dashboard
//
// The code of a page is only loaded when somebody opens it, and React Router
// renders what the file exports as Component. A page that breaks or cannot be
// loaded leaves the others alone. The scope and the intel page are inside the
// shell. The landing page is not, and it also answers every unknown path.
//
// Key exports:
//   router - The landing page, the scope and the intel page
//
// Connects to:
//   App.tsx - renders the router
//   shell.tsx - is the frame around scope and intel
//   config.ts - ROUTES has the paths
//   index.tsx - each page has one: landing, scope, intel
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { ROUTES } from '@/config'
import { PageError, PageLoading, Shell } from './shell'

const PAGE: RouteObject = {
  hydrateFallbackElement: <PageLoading />,
  errorElement: <PageError />,
}

const routes: RouteObject[] = [
  {
    ...PAGE,
    path: ROUTES.HOME,
    lazy: () => import('@/pages/landing'),
  },
  {
    element: <Shell />,
    children: [
      {
        ...PAGE,
        path: ROUTES.SCOPE,
        lazy: () => import('@/pages/scope'),
      },
      {
        ...PAGE,
        path: ROUTES.INTEL,
        lazy: () => import('@/pages/intel'),
      },
    ],
  },
  {
    ...PAGE,
    path: '*',
    lazy: () => import('@/pages/landing'),
  },
]

export const router = createBrowserRouter(routes)
