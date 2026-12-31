// ===================
// © AngelaMos | 2026
// routers.tsx
//
// Browser router with lazy-loaded page routes under the
// Shell layout
//
// Defines a createBrowserRouter with Shell as the root
// layout element containing 3 lazy-loaded child routes:
// dashboard (/), threats (/threats), and models (/models).
// A route without a path is between them. It shows
// PageLoading and PageError where the page would be, so the
// menu of the Shell keeps working, and the router clears the
// error when another page is opened.
// Unknown paths lead to the dashboard. They are one of these
// routes, so the Shell is there while its file is loading, and
// their loader replaces the path, so Back does not return to it
// ===================

import { createBrowserRouter, type RouteObject, replace } from 'react-router-dom'
import { ROUTES } from '@/config'
import { PageError, PageLoading, Shell } from './shell'

const routes: RouteObject[] = [
  {
    element: <Shell />,
    errorElement: <PageError />,
    children: [
      {
        hydrateFallbackElement: <PageLoading />,
        errorElement: <PageError />,
        children: [
          {
            path: ROUTES.DASHBOARD,
            lazy: () => import('@/pages/dashboard'),
          },
          {
            path: ROUTES.THREATS,
            lazy: () => import('@/pages/threats'),
          },
          {
            path: ROUTES.MODELS,
            lazy: () => import('@/pages/models'),
          },
          {
            path: '*',
            loader: () => replace(ROUTES.DASHBOARD),
          },
        ],
      },
    ],
  },
]

export const router = createBrowserRouter(routes)
