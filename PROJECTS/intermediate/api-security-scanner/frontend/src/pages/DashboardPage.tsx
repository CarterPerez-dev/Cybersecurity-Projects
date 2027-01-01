// ===========================
// ©AngelaMos | 2025
// DashboardPage.tsx
//
// Page at /, with the form for a new scan above the list of scans
//
// The header has the email of the user and a button that logs out.
//
// Connects to:
//   router.tsx - shows it to a user who is logged in
//   NewScanForm.tsx, ScansList.tsx - the two parts of the page
//   authStore.ts - has the user
//   useAuth.ts - useLogout()
// ===========================

import { Button } from '@/components/common/Button'
import { NewScanForm } from '@/components/scan/NewScanForm'
import { ScansList } from '@/components/scan/ScansList'
import { useLogout } from '@/hooks/useAuth'
import { useAuthStore } from '@/store/authStore'
import './DashboardPage.css'

export const DashboardPage = (): React.ReactElement => {
  const logout = useLogout()
  const user = useAuthStore((state) => state.user)

  return (
    <div className="dashboard">
      <div className="dashboard__container">
        <header className="dashboard__header">
          <div className="dashboard__header-content">
            <div className="dashboard__header-text">
              <h1 className="dashboard__title">API Security Scanner</h1>
              <p className="dashboard__subtitle">
                Test your APIs for security vulnerabilities
              </p>
            </div>
            <div className="dashboard__header-actions">
              <span className="dashboard__user-email">{user?.email}</span>
              <Button onClick={logout} variant="secondary">
                Logout
              </Button>
            </div>
          </div>
        </header>

        <div className="dashboard__content">
          <section className="dashboard__section">
            <h2 className="dashboard__section-title">New Scan</h2>
            <NewScanForm />
          </section>

          <section className="dashboard__section">
            <h2 className="dashboard__section-title">Recent Scans</h2>
            <ScansList />
          </section>
        </div>
      </div>
    </div>
  )
}
