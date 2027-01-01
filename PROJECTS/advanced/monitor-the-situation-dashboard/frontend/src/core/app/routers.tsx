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
//   config.ts - ROUTES has the addresses
//   index.tsx - each page has one: dashboard, login, register, settings, admin
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { ProtectedRoute } from './protected-route'

const routes: RouteObject[] = [
  {
    path: ROUTES.HOME,
    lazy: () => import('@/pages/dashboard'),
  },
  {
    path: ROUTES.LOGIN,
    lazy: () => import('@/pages/login'),
  },
  {
    path: ROUTES.REGISTER,
    lazy: () => import('@/pages/register'),
  },
  {
    element: <ProtectedRoute />,
    children: [
      {
        path: ROUTES.SETTINGS,
        lazy: () => import('@/pages/settings'),
      },
    ],
  },
  {
    element: <ProtectedRoute allowedRoles={[UserRole.ADMIN]} />,
    children: [
      {
        path: ROUTES.ADMIN.USERS,
        lazy: () => import('@/pages/admin'),
      },
    ],
  },
  {
    path: '*',
    lazy: () => import('@/pages/dashboard'),
  },
]

export const router = createBrowserRouter(routes)
