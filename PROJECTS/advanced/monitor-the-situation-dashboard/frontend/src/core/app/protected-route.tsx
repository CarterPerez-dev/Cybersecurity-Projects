// ===================
// © AngelaMos | 2025
// protected-route.tsx
//
// Route for pages that need a login, or a role as well
//
// Without a login it leads to the login page, and with another role to
// /unauthorized. The auth store remembers the user, so the page is shown while
// /auth/me is still loading, and it stays open if that request fails. The API
// client ends the session when the backend refuses the refresh token.
//
// Key components:
//   ProtectedRoute - Renders the routes below it, for allowedRoles if they are
//     given. redirectTo can name another page than the login page
//
// Connects to:
//   routers.tsx - puts it around the settings and the admin page
//   useAuth.ts - useCurrentUser() asks for /auth/me
//   auth.store.ts - has the user, the role and the state of the session
// ===================

import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useCurrentUser } from '@/api/hooks'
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

  const { isLoading: hydrating, isError: hydrationFailed } = useCurrentUser()

  if (isLoading || (isAuthenticated && hydrating && user === null)) {
    return <div>Loading…</div>
  }

  if (!isAuthenticated || (hydrationFailed && user === null)) {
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
