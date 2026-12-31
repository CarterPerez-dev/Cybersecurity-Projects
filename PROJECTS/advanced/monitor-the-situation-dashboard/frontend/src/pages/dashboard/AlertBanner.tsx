// ===================
// ©AngelaMos | 2026
// AlertBanner.tsx
//
// Banner that announces new KEV entries and strong earthquakes
//
// It shows one alert at a time, in the order in which they arrived. An alert
// goes away after 30 seconds or when it is dismissed, and the next one follows.
//
// Connects to:
//   ui.ts - has the alerts, dismissAlert() removes the first
//   lifecycle.ts - adds an alert when such an event arrives
//   Dashboard.tsx - renders the banner
// ===================

import { useEffect } from 'react'
import { FiX } from 'react-icons/fi'
import { useUIStore } from '@/stores/ui'
import styles from './AlertBanner.module.scss'

const AUTO_DISMISS_MS = 30_000

export function AlertBanner(): React.ReactElement | null {
  const alert = useUIStore((s) => s.alerts.at(0))
  const dismiss = useUIStore((s) => s.dismissAlert)

  useEffect(() => {
    if (!alert) return
    const id = setTimeout(dismiss, AUTO_DISMISS_MS)
    return () => clearTimeout(id)
  }, [alert, dismiss])

  if (!alert) return null

  return (
    <aside className={styles.banner} role="alert">
      <span className={styles.message}>{alert.message}</span>
      <button
        type="button"
        className={styles.dismiss}
        onClick={dismiss}
        aria-label="Dismiss"
      >
        <FiX aria-hidden />
      </button>
    </aside>
  )
}

AlertBanner.displayName = 'AlertBanner'
