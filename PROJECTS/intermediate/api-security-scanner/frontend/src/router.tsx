// ===========================
// ©AngelaMos | 2025
// router.tsx
//
// Application routing configuration
//
// The dashboard and the results of a scan are inside ProtectedRoute, so they
// need a login. An address without a route leads to the dashboard.
//
// Connects to:
//   App.tsx - shows the page that belongs to the address
//   ProtectedRoute.tsx - sends everybody without a login to /login
//   DashboardPage.tsx, ScanResultsPage.tsx - the pages behind the login
//   LoginPage.tsx, RegisterPage.tsx - the pages for everybody
// ===========================

import { createBrowserRouter, Navigate } from 'react-router-dom'
import { ProtectedRoute } from '@/components/common/ProtectedRoute'
import { DashboardPage } from '@/pages/DashboardPage'
import { LoginPage } from '@/pages/LoginPage'
import { RegisterPage } from '@/pages/RegisterPage'
import { ScanResultsPage } from '@/pages/ScanResultsPage'

export const router = createBrowserRouter([
  {
    path: '/login',
    element: <LoginPage />,
  },
  {
    path: '/register',
    element: <RegisterPage />,
  },
  {
    path: '/',
    element: (
      <ProtectedRoute>
        <DashboardPage />
      </ProtectedRoute>
    ),
  },
  {
    path: '/scans/:id',
    element: (
      <ProtectedRoute>
        <ScanResultsPage />
      </ProtectedRoute>
    ),
  },
  {
    path: '*',
    element: <Navigate to="/" replace />,
  },
])
