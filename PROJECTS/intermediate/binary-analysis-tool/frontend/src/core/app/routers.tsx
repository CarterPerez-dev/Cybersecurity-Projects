// ===================
// © AngelaMos | 2026
// routers.tsx
//
// Browser router definition with lazy-loaded routes
// wrapped in a Shell layout
//
// Declares three route entries under a single Shell
// parent: ROUTES.HOME loads the landing page, ROUTES
// .ANALYSIS loads the analysis results page, and a
// wildcard catch-all falls back to landing. Both page
// components are loaded by the lazy() function of their
// route, and each of them has a chunk of its own. A route
// without a path around them shows PageLoading until the
// first one is there, and PageError in the place of a page
// that breaks or whose code cannot be loaded. The next page
// that is opened works again
//
// Connects to:
//   config.ts       - ROUTES path constants
//   shell.tsx       - Shell layout wrapper, PageError,
//                     PageLoading
//   pages/landing   - lazy-loaded upload page
//   pages/analysis  - lazy-loaded results page
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { ROUTES } from '@/config'
import { PageError, PageLoading, Shell } from './shell'

const routes: RouteObject[] = [
  {
    element: <Shell />,
    children: [
      {
        hydrateFallbackElement: <PageLoading />,
        errorElement: <PageError />,
        children: [
          {
            path: ROUTES.HOME,
            lazy: () => import('@/pages/landing'),
          },
          {
            path: ROUTES.ANALYSIS,
            lazy: () => import('@/pages/analysis'),
          },
          {
            path: '*',
            lazy: () => import('@/pages/landing'),
          },
        ],
      },
    ],
  },
]

export const router = createBrowserRouter(routes)
