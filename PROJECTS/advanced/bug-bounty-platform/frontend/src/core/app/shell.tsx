// ===================
// AngelaMos | 2026
// shell.tsx
//
// Frame around the pages behind the login: sidebar, header and content
//
// Every account can own programs, so everybody sees the section Company. The
// section Admin is for admins. The Shell is around every page behind the login, so
// it loads the signed-in user as well and puts what has arrived into the store. A
// name or a role that was changed somewhere else gets to all pages that way. It waits
// until the page has an access token. A page with public data alone needs none, and a
// reload in the middle of a refresh ends the session. A new page needs a title in
// getPageTitle, or the header calls it Dashboard. PageLoading is shown until the file
// of the first page has arrived, and PageError in place of a page that crashed or
// whose file is gone. Its button reloads the document, because the router asks for
// the file of a page only once.
//
// Key components:
//   Shell - the frame with the menu
//   PageLoading, PageError - what is shown where a page would be
//
// Connects to:
//   routers.tsx - puts it around the pages, and shows the other two
//   shell.ui.store.ts - knows if the sidebar is open or collapsed
//   auth.store.ts - the user, whether it is an admin, and the access token
//   useUsers.ts - useCurrentUser loads the user
//   useAuth.ts - useLogout, for the button in the sidebar
//   load-error.tsx - says what went wrong with a page
// ===================

import { useEffect } from 'react'
import {
  LuBuilding2,
  LuChartNetwork,
  LuChevronLeft,
  LuChevronRight,
  LuFileText,
  LuInbox,
  LuLayoutDashboard,
  LuLogOut,
  LuMenu,
  LuSettings,
  LuTarget,
  LuUsers,
} from 'react-icons/lu'
import {
  Link,
  NavLink,
  Outlet,
  useLocation,
  useRouteError,
} from 'react-router-dom'
import { useCurrentUser, useLogout } from '@/api/hooks'
import { ROUTES } from '@/config'
import { useAuthStore, useIsAdmin, useUIStore, useUser } from '@/core/lib'
import { LoadError } from './load-error'
import styles from './shell.module.scss'

const NAV_ITEMS = [
  { path: ROUTES.DASHBOARD, label: 'Dashboard', icon: LuLayoutDashboard },
  { path: ROUTES.PROGRAMS.LIST, label: 'Programs', icon: LuTarget },
  { path: ROUTES.REPORTS.LIST, label: 'My Reports', icon: LuFileText },
  { path: ROUTES.SETTINGS, label: 'Settings', icon: LuSettings },
]

const COMPANY_NAV_ITEMS = [
  { path: ROUTES.COMPANY.PROGRAMS, label: 'My Programs', icon: LuBuilding2 },
  { path: ROUTES.COMPANY.INBOX, label: 'Inbox', icon: LuInbox },
]

const ADMIN_NAV_ITEMS = [
  { path: ROUTES.ADMIN.DASHBOARD, label: 'Statistics', icon: LuChartNetwork },
  { path: ROUTES.ADMIN.USERS, label: 'Users', icon: LuUsers },
  { path: ROUTES.ADMIN.PROGRAMS, label: 'Programs', icon: LuTarget },
  { path: ROUTES.ADMIN.REPORTS, label: 'Reports', icon: LuFileText },
]

export function PageError(): React.ReactElement {
  return (
    <LoadError
      subject="this page"
      error={useRouteError()}
      onRetry={() => window.location.reload()}
    />
  )
}

export function PageLoading(): React.ReactElement {
  return <div className={styles.loading}>Loading...</div>
}

function getPageTitle(pathname: string, isAdmin: boolean): string {
  if (isAdmin) {
    const adminItem = ADMIN_NAV_ITEMS.find((i) => i.path === pathname)
    if (adminItem) {
      return `Admin: ${adminItem.label}`
    }
  }
  if (pathname.startsWith('/programs/') && pathname.includes('/submit')) {
    return 'Submit Report'
  }
  if (pathname.startsWith('/programs/')) {
    return 'Program'
  }
  if (pathname.startsWith('/reports/')) {
    return 'Report'
  }
  if (pathname === ROUTES.COMPANY.NEW_PROGRAM) {
    return 'New Program'
  }
  if (pathname.startsWith('/company/programs/') && pathname.endsWith('/edit')) {
    return 'Edit Program'
  }
  if (pathname.startsWith('/company/reports/')) {
    return 'Triage Report'
  }
  const companyItem = COMPANY_NAV_ITEMS.find((i) => i.path === pathname)
  if (companyItem) {
    return companyItem.label
  }
  const item = NAV_ITEMS.find((i) => i.path === pathname)
  return item?.label ?? 'Dashboard'
}

export function Shell(): React.ReactElement {
  const location = useLocation()
  const { sidebarOpen, sidebarCollapsed, toggleSidebar, toggleSidebarCollapsed } =
    useUIStore()
  const { mutate: logout } = useLogout()
  const isAdmin = useIsAdmin()
  const user = useUser()
  const updateUser = useAuthStore((s) => s.updateUser)
  const hasAccessToken = useAuthStore((s) => s.accessToken !== null)
  const { data: loadedUser } = useCurrentUser(hasAccessToken)

  useEffect(() => {
    if (loadedUser) updateUser(loadedUser)
  }, [loadedUser, updateUser])

  const pageTitle = getPageTitle(location.pathname, isAdmin)
  const avatarLetter =
    user?.full_name?.[0]?.toUpperCase() ?? user?.email?.[0]?.toUpperCase() ?? 'U'

  return (
    <div className={styles.shell}>
      <aside
        className={`${styles.sidebar} ${sidebarOpen ? styles.open : ''} ${sidebarCollapsed ? styles.collapsed : ''}`}
      >
        <div className={styles.sidebarHeader}>
          <span className={styles.logo}>BugBounty</span>
          <button
            type="button"
            className={styles.collapseBtn}
            onClick={toggleSidebarCollapsed}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {sidebarCollapsed ? <LuChevronRight /> : <LuChevronLeft />}
          </button>
        </div>

        <nav className={styles.nav}>
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `${styles.navItem} ${isActive ? styles.active : ''}`
              }
              onClick={() => sidebarOpen && toggleSidebar()}
            >
              <item.icon className={styles.navIcon} />
              <span className={styles.navLabel}>{item.label}</span>
            </NavLink>
          ))}
          <div className={styles.navDivider} />
          <span className={styles.navSection}>Company</span>
          {COMPANY_NAV_ITEMS.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `${styles.navItem} ${isActive ? styles.active : ''}`
              }
              onClick={() => sidebarOpen && toggleSidebar()}
            >
              <item.icon className={styles.navIcon} />
              <span className={styles.navLabel}>{item.label}</span>
            </NavLink>
          ))}
          {isAdmin && (
            <>
              <div className={styles.navDivider} />
              <span className={styles.navSection}>Admin</span>
              {ADMIN_NAV_ITEMS.map((item) => (
                <NavLink
                  key={item.path}
                  to={item.path}
                  className={({ isActive }) =>
                    `${styles.navItem} ${isActive ? styles.active : ''}`
                  }
                  onClick={() => sidebarOpen && toggleSidebar()}
                >
                  <item.icon className={styles.navIcon} />
                  <span className={styles.navLabel}>{item.label}</span>
                </NavLink>
              ))}
            </>
          )}
        </nav>

        <div className={styles.sidebarFooter}>
          <button
            type="button"
            className={styles.logoutBtn}
            onClick={() => logout()}
          >
            <LuLogOut className={styles.logoutIcon} />
            <span className={styles.logoutText}>Logout</span>
          </button>
        </div>
      </aside>

      {sidebarOpen && (
        <button
          type="button"
          className={styles.overlay}
          onClick={toggleSidebar}
          onKeyDown={(e) => e.key === 'Escape' && toggleSidebar()}
          aria-label="Close sidebar"
        />
      )}

      <div
        className={`${styles.main} ${sidebarCollapsed ? styles.collapsed : ''}`}
      >
        <header className={styles.header}>
          <div className={styles.headerLeft}>
            <button
              type="button"
              className={styles.menuBtn}
              onClick={toggleSidebar}
              aria-label="Toggle menu"
            >
              <LuMenu />
            </button>
            <h1 className={styles.pageTitle}>{pageTitle}</h1>
          </div>

          <div className={styles.headerRight}>
            <Link to={ROUTES.SETTINGS} className={styles.avatar}>
              {avatarLetter}
            </Link>
          </div>
        </header>

        <main className={styles.content}>
          <Outlet />
        </main>
      </div>
    </div>
  )
}
