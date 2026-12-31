// ===================
// ©AngelaMos | 2026
// routers.tsx
//
// Routes of the app, which all show their page inside the shell
//
// The code of a page is only downloaded when somebody opens it, and then React
// Router renders what the file exports as Component. If the download fails, it
// shows an error page of its own, because no route here has one.
//
// Key exports:
//   router - The form, the manage page, and a page for every other path
//
// Connects to:
//   App.tsx - renders the router
//   shell.tsx - the frame around every page
//   config.ts - ROUTES has the paths
//   index.tsx - each page has one: landing, manage, notfound
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { ROUTES } from '@/config'
import { Shell } from './shell'

const routes: RouteObject[] = [
  {
    element: <Shell />,
    children: [
      {
        path: ROUTES.HOME,
        lazy: () => import('@/pages/landing'),
      },
      {
        path: ROUTES.MANAGE,
        lazy: () => import('@/pages/manage'),
      },
      {
        path: '*',
        lazy: () => import('@/pages/notfound'),
      },
    ],
  },
]

export const router = createBrowserRouter(routes)
