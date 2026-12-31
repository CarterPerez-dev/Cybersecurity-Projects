// ===================
// © AngelaMos | 2026
// routers.tsx
//
// Routes of the app, which show the arena under every path
//
// The code of the page is loaded separately, and React Router renders what it
// exports as Component. The frame is there from the start. It stays while the
// code is on its way, if it cannot be loaded, and if the page breaks.
//
// Connects to:
//   App.tsx - renders the router
//   shell.tsx - is the frame around the page
//   index.tsx (arena) - is the only page
//   config.ts - ROUTES has the path of the page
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
            lazy: () => import('@/pages/arena'),
          },
          {
            path: '*',
            lazy: () => import('@/pages/arena'),
          },
        ],
      },
    ],
  },
]

export const router = createBrowserRouter(routes)
