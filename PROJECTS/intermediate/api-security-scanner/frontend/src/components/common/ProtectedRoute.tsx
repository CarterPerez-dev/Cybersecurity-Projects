// ===========================
// ©AngelaMos | 2025
// ProtectedRoute.tsx
//
// Shows its children only to a user who is logged in
//
// Everybody else is sent to /login. Until the store has looked for a stored
// login it says "Loading...", or every reload would end on the login page. It
// only hides pages and protects no data. The backend does that, it checks the
// token of every request for scans.
//
// Connects to:
//   router.tsx - puts it around the dashboard and the results of a scan
//   authStore.ts - has isLoading and isAuthenticated
//   App.tsx - lets the store look for a login when the app starts
// ===========================

import { Navigate } from 'react-router-dom'
import { useAuthStore } from '@/store/authStore'

interface ProtectedRouteProps {
  children: React.ReactNode
}

export const ProtectedRoute = ({
  children,
}: ProtectedRouteProps): React.ReactElement => {
  const { isAuthenticated, isLoading } = useAuthStore()

  if (isLoading) {
    return (
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          minHeight: '100vh',
          backgroundColor: '#000',
          color: '#fff',
        }}
      >
        <p>Loading...</p>
      </div>
    )
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />
  }

  return children as React.ReactElement
}
