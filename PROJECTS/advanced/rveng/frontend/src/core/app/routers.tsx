// ===================
// © AngelaMos | 2026
// routers.tsx
//
// Routes of the app: the list of challenges, and the page of one challenge
//
// An unknown path shows the list too. The code of a page is loaded when
// somebody opens it, and React Router renders what the file exports as
// Component. If the code cannot be loaded, React Router shows an error page of
// its own, without the frame.
//
// Key exports:
//   router - both pages, inside the frame
//
// Connects to:
//   App.tsx - renders the router
//   shell.tsx - is the frame around the pages
//   index.tsx (browser), index.tsx (workspace) - are the pages
//   config.ts - ROUTES has the paths
// ===================

import { createBrowserRouter } from 'react-router-dom'
import { ROUTES } from '@/config'
import { Shell } from './shell'

export const router = createBrowserRouter([
  {
    element: <Shell />,
    children: [
      {
        path: ROUTES.HOME,
        lazy: () => import('@/pages/browser'),
      },
      {
        path: ROUTES.CHALLENGE,
        lazy: () => import('@/pages/workspace'),
      },
      {
        path: '*',
        lazy: () => import('@/pages/browser'),
      },
    ],
  },
])
