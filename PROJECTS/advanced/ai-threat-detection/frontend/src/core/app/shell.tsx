// ===================
// © AngelaMos | 2026
// shell.tsx
//
// Root application shell with sidebar navigation, header,
// and content outlet
//
// Renders a collapsible sidebar with NavLink items
// (Dashboard, Threats, Models), a mobile hamburger menu
// toggle with overlay dismiss, a header showing the current
// page title, and a main content area for the page. Sidebar
// collapsed state persists via the Zustand UIStore.
// PageLoading stands in until the first page has arrived, and
// PageError for a page that broke or whose file is gone. Its
// Retry reloads the document, because the router asks for the
// file of a page only once. Connects to core/app/routers,
// core/lib, components/load-error
// ===================

import {
  LuChevronLeft,
  LuChevronRight,
  LuCpu,
  LuLayoutDashboard,
  LuMenu,
  LuShield,
} from 'react-icons/lu'
import { NavLink, Outlet, useLocation, useRouteError } from 'react-router-dom'
import { LoadError } from '@/components/load-error'
import { ROUTES } from '@/config'
import { useUIStore } from '@/core/lib'
import styles from './shell.module.scss'

const NAV_ITEMS = [
  { path: ROUTES.DASHBOARD, label: 'Dashboard', icon: LuLayoutDashboard },
  { path: ROUTES.THREATS, label: 'Threats', icon: LuShield },
  { path: ROUTES.MODELS, label: 'Models', icon: LuCpu },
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

function getPageTitle(pathname: string): string {
  const item = NAV_ITEMS.find((i) => i.path === pathname)
  return item?.label ?? 'Dashboard'
}

export function Shell(): React.ReactElement {
  const location = useLocation()
  const { sidebarOpen, sidebarCollapsed, toggleSidebar, toggleSidebarCollapsed } =
    useUIStore()

  const pageTitle = getPageTitle(location.pathname)

  return (
    <div className={styles.shell}>
      <aside
        className={`${styles.sidebar} ${sidebarOpen ? styles.open : ''} ${sidebarCollapsed ? styles.collapsed : ''}`}
      >
        <div className={styles.sidebarHeader}>
          <span className={styles.logo}>
            {sidebarCollapsed ? 'AV' : 'AngelusVigil'}
          </span>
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
        </nav>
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
        </header>

        <main className={styles.content}>
          <Outlet />
        </main>
      </div>
    </div>
  )
}
