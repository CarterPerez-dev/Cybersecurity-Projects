// ===================
// AngelaMos | 2026
// routers.tsx
//
// All pages of the app, with their addresses
//
// The router does not look at the folders in routes/, so a new page needs an
// entry here. A page is downloaded when somebody opens it, and its file has to
// export it as Component. ProtectedRoute asks for a login or the admin role.
// Between the Shell and its pages is a route without a path. If a page crashes,
// PageError takes its place there, so the menu keeps working, and the router
// clears the error when another page is opened. The outermost route does the same
// for everything outside of the Shell. /unauthorized and unknown addresses show
// the landing page.
//
// Connects to:
//   config.ts - ROUTES, only addresses with a slug or an ID are written out here
//   protected-route.tsx, shell.tsx - the login, and the frame around a page
//   landing/index.tsx, submit.tsx and the other pages - loaded by their routes
//   App.tsx, testing/app.tsx - render the router, and open pages with it
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { ProtectedRoute } from './protected-route'
import { PageError, PageLoading, Shell } from './shell'

const inShell = (pages: RouteObject[]): RouteObject[] => [
  {
    element: <Shell />,
    children: [
      {
        hydrateFallbackElement: <PageLoading />,
        errorElement: <PageError />,
        children: pages,
      },
    ],
  },
]

const routes: RouteObject[] = [
  {
    hydrateFallbackElement: <PageLoading />,
    errorElement: <PageError />,
    children: [
      {
        path: ROUTES.HOME,
        lazy: () => import('@/routes/landing'),
      },
      {
        path: ROUTES.LOGIN,
        lazy: () => import('@/routes/login'),
      },
      {
        path: ROUTES.REGISTER,
        lazy: () => import('@/routes/register'),
      },
      {
        element: <ProtectedRoute />,
        children: inShell([
          {
            path: ROUTES.DASHBOARD,
            lazy: () => import('@/routes/dashboard'),
          },
          {
            path: ROUTES.SETTINGS,
            lazy: () => import('@/routes/settings'),
          },
          {
            path: ROUTES.PROGRAMS.LIST,
            lazy: () => import('@/routes/programs'),
          },
          {
            path: '/programs/:slug',
            lazy: () => import('@/routes/programs/[slug]'),
          },
          {
            path: '/programs/:slug/submit',
            lazy: () => import('@/routes/programs/[slug]/submit'),
          },
          {
            path: ROUTES.REPORTS.LIST,
            lazy: () => import('@/routes/reports'),
          },
          {
            path: '/reports/:id',
            lazy: () => import('@/routes/reports/[id]'),
          },
          {
            path: ROUTES.COMPANY.PROGRAMS,
            lazy: () => import('@/routes/company/programs'),
          },
          {
            path: ROUTES.COMPANY.NEW_PROGRAM,
            lazy: () => import('@/routes/company/programs/new'),
          },
          {
            path: '/company/programs/:slug/edit',
            lazy: () => import('@/routes/company/programs/[id]/edit'),
          },
          {
            path: ROUTES.COMPANY.INBOX,
            lazy: () => import('@/routes/company/inbox'),
          },
          {
            path: '/company/reports/:id',
            lazy: () => import('@/routes/company/reports/[id]'),
          },
        ]),
      },
      {
        element: <ProtectedRoute allowedRoles={[UserRole.ADMIN]} />,
        children: inShell([
          {
            path: ROUTES.ADMIN.DASHBOARD,
            lazy: () => import('@/routes/admin/stats'),
          },
          {
            path: ROUTES.ADMIN.USERS,
            lazy: () => import('@/routes/admin'),
          },
          {
            path: ROUTES.ADMIN.PROGRAMS,
            lazy: () => import('@/routes/admin/programs'),
          },
          {
            path: ROUTES.ADMIN.REPORTS,
            lazy: () => import('@/routes/admin/reports'),
          },
        ]),
      },
      {
        path: ROUTES.UNAUTHORIZED,
        lazy: () => import('@/routes/landing'),
      },
      {
        path: '*',
        lazy: () => import('@/routes/landing'),
      },
    ],
  },
]

export const router = createBrowserRouter(routes)
