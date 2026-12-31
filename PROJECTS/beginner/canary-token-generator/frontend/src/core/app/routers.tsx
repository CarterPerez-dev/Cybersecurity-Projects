// ===================
// ©AngelaMos | 2026
// routers.tsx
//
// Routes of the app
//
// The code of a page is only downloaded when somebody opens it, and then React
// Router renders what the file exports as Component. If the download fails or
// the page throws, PageError takes its place. It is part of the main bundle, so
// it is there when nothing else can be loaded.
//
// Key exports:
//   routes - The form, the manage page, and a page for every other path
//   router - The same routes on the address bar of the browser
//
// Connects to:
//   App.tsx - renders the router
//   shell.tsx - has PageError
//   config.ts - ROUTES has the paths
//   index.tsx - each page has one: landing, manage, notfound
//   routers.test.tsx - opens the routes without a browser
// ===================

import { createBrowserRouter, type RouteObject } from 'react-router-dom'
import { ROUTES } from '@/config'
import { PageError } from './shell'

export const routes: RouteObject[] = [
  {
    errorElement: <PageError />,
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
