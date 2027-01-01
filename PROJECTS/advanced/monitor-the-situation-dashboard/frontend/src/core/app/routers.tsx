// ===================
// ©AngelaMos | 2026
// routers.tsx
//
// Routes of the app
//
// The settings need a login, and the list of users needs an admin. Every address
// without a route shows the dashboard. Among them are /dashboard, to which the
// login page leads, and /unauthorized. A page is only downloaded when somebody
// opens it.
//
// Key exports:
//   router - The router with all routes
//
// Connects to:
//   App.tsx - renders the router
//   protected-route.tsx - checks the login and the role
//   route-error.tsx - takes the place of a page that cannot be loaded or shown
//   config.ts - ROUTES has the addresses
//   index.tsx - each page has one: dashboard, login, register, settings, admin
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { ProtectedRoute } from './protected-route'
import { pageFile, RouteError } from './route-error'

const routes: RouteObject[] = [
  {
    path: ROUTES.HOME,
    lazy: pageFile(() => import('@/pages/dashboard')),
  },
  {
    path: ROUTES.LOGIN,
    lazy: pageFile(() => import('@/pages/login')),
  },
  {
    path: ROUTES.REGISTER,
    lazy: pageFile(() => import('@/pages/register')),
  },
  {
    element: <ProtectedRoute />,
    children: [
      {
        path: ROUTES.SETTINGS,
        lazy: pageFile(() => import('@/pages/settings')),
      },
    ],
  },
  {
    element: <ProtectedRoute allowedRoles={[UserRole.ADMIN]} />,
    children: [
      {
        path: ROUTES.ADMIN.USERS,
        lazy: pageFile(() => import('@/pages/admin')),
      },
    ],
  },
  {
    path: '*',
    lazy: pageFile(() => import('@/pages/dashboard')),
  },
]

export const router = createBrowserRouter([
  { ErrorBoundary: RouteError, children: routes },
])
