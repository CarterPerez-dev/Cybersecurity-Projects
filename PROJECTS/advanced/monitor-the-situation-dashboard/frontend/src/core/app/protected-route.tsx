// ===================
// © AngelaMos | 2025
// protected-route.tsx
//
// Route for pages that need a login, or a role as well
//
// The page is only shown after /auth/me has answered once, because the store may
// remember a session that has ended or an old role. Until then it says that it is
// loading, in the look of the login page and the settings. If /auth/me fails, the
// user of the last login counts, and a page that is open stays open. Without a
// login the route leads to the login page, which gets the address in state.from,
// and with another role to /unauthorized.
//
// Key components:
//   ProtectedRoute - Renders the routes below it, for allowedRoles if they are
//     given. redirectTo can name another page than the login page
//
// Connects to:
//   routers.tsx - puts it around the settings and the admin page
//   useAuth.ts - useCurrentUser() asks for /auth/me and updates the store
//   auth.store.ts - has the user, the role and the state of the session
//   index.tsx (login) - goes back to state.from after the login
// ===================

import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useCurrentUser } from '@/api/hooks'
import type { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { useAuthStore } from '@/core/lib'
import styles from './protected-route.module.scss'

interface ProtectedRouteProps {
  allowedRoles?: UserRole[]
  redirectTo?: string
}

export function ProtectedRoute({
  allowedRoles,
  redirectTo = ROUTES.LOGIN,
}: ProtectedRouteProps): React.ReactElement {
  const location = useLocation()
  const { isAuthenticated, user } = useAuthStore()
  const { isFetched } = useCurrentUser()

  if (isAuthenticated && !isFetched) {
    return <div className={styles.loading}>Loading…</div>
  }

  if (!isAuthenticated || user === null) {
    return (
      <Navigate
        to={redirectTo}
        state={{ from: location.pathname + location.search }}
        replace
      />
    )
  }

  if (allowedRoles !== undefined && !allowedRoles.includes(user.role)) {
    return <Navigate to={ROUTES.UNAUTHORIZED} replace />
  }

  return <Outlet />
}
