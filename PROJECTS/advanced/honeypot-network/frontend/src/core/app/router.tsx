// ===================
// ©AngelaMos | 2026
// router.tsx
//
// Routes of the dashboard, which all show their page inside the shell
//
// A path without a route gets the plain error page of React Router. The links
// in the shell and in the pages spell the paths out again, and so does ROUTES
// in config.ts, which only the tests read. A path that changes here has to
// change there as well.
//
// Connects to:
//   App.tsx - shows the router
//   shell.tsx - the frame around every page, with the navigation
//   index.tsx, detail.tsx (pages) - the pages
// ===================

import { createBrowserRouter } from 'react-router-dom'
import { AttackersPage } from '@/pages/attackers'
import { AttackerDetailPage } from '@/pages/attackers/detail'
import { DashboardPage } from '@/pages/dashboard'
import { EventsPage } from '@/pages/events'
import { IntelPage } from '@/pages/intel'
import { MitrePage } from '@/pages/mitre'
import { SessionsPage } from '@/pages/sessions'
import { SessionDetailPage } from '@/pages/sessions/detail'
import { Shell } from './shell'

export const router = createBrowserRouter([
  {
    element: <Shell />,
    children: [
      { index: true, element: <DashboardPage /> },
      { path: 'events', element: <EventsPage /> },
      { path: 'sessions', element: <SessionsPage /> },
      { path: 'sessions/:id', element: <SessionDetailPage /> },
      { path: 'attackers', element: <AttackersPage /> },
      { path: 'attackers/:id', element: <AttackerDetailPage /> },
      { path: 'mitre', element: <MitrePage /> },
      { path: 'intel', element: <IntelPage /> },
    ],
  },
])
