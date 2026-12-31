// ===================
// © AngelaMos | 2025
// protected-route.tsx
//
// Route for pages that need a login, or a certain role
//
// A visitor goes to the login page, which leads back to the address that was
// asked for. An account without the role goes to /unauthorized, which shows the
// landing page. All this only decides what the browser shows. The API checks
// every request itself.
//
// Key components:
//   ProtectedRoute - renders the routes below it, for allowedRoles if given
//
// Connects to:
//   routers.tsx - puts it around the pages for users and for admins
//   auth.store.ts - knows who is signed in, and with which role
//   login/index.tsx - leads back to the address in the state of the location
// ===================

import { Navigate, Outlet, useLocation } from 'react-router-dom'
import type { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { useAuthStore } from '@/core/lib'

interface ProtectedRouteProps {
  allowedRoles?: UserRole[]
  redirectTo?: string
}

export function ProtectedRoute({
  allowedRoles,
  redirectTo = ROUTES.LOGIN,
}: ProtectedRouteProps): React.ReactElement {
  const location = useLocation()
  const { isAuthenticated, isLoading, user } = useAuthStore()

  if (isLoading) {
    return <div>Loading...</div>
  }

  if (!isAuthenticated) {
    return (
      <Navigate
        to={redirectTo}
        state={{ from: location.pathname + location.search }}
        replace
      />
    )
  }

  if (
    allowedRoles !== undefined &&
    allowedRoles.length > 0 &&
    user !== null &&
    !allowedRoles.includes(user.role)
  ) {
    return <Navigate to={ROUTES.UNAUTHORIZED} replace />
  }

  return <Outlet />
}
