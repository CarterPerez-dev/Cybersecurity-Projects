// ===================
// ©AngelaMos | 2026
// alert-feed.tsx
//
// Panel with the latest alerts of all rules
//
// The number in its head counts the alerts in the list, which holds at most
// ALERT_PAGE of them, and not all in the database. An empty list only means
// that all is clear if the last request was answered. Otherwise the panel says
// that it has no answer yet.
//
// Key components:
//   AlertFeed - Takes a class name, and loads the alerts itself
//
// Connects to:
//   index.tsx (scope) - shows it below the other panels
//   index.ts (hooks) - useRecentAlerts() loads the alerts
//   atoms.tsx, marks.tsx - have the tags and the frame
// ===================

import { useRecentAlerts } from '@/api/hooks'
import { type Alert, formatClock, formatCount } from '@/api/types'
import { NO_ANSWER } from '@/config'
import styles from './alert-feed.module.scss'
import { RuleTag, SeverityTag } from './atoms'
import { cx } from './cx'
import { CropFrame } from './marks'

function AlertEntry({ alert }: { alert: Alert }): React.ReactElement {
  return (
    <li className={styles.entry} data-sev={alert.severity}>
      <div className={styles.head}>
        <SeverityTag severity={alert.severity} />
        <RuleTag rule={alert.rule} />
        <span className={styles.time}>{formatClock(alert.ts_nanos)}</span>
        {alert.ip && <span className={styles.ip}>{alert.ip}</span>}
      </div>
      <div className={styles.title}>{alert.title}</div>
      <p className={styles.detail}>{alert.detail}</p>
    </li>
  )
}

export function AlertFeed({
  className,
}: {
  className?: string
}): React.ReactElement {
  const { data, isSuccess } = useRecentAlerts()
  const alerts = data ?? []

  const aside = (
    <span className={styles.aside}>{formatCount(data?.length)} signed</span>
  )

  return (
    <CropFrame
      label="alert ledger // provenance"
      aside={aside}
      className={cx(styles.frame, className)}
    >
      <div className={styles.scroll}>
        {alerts.length === 0 ? (
          <div className={styles.idle}>
            {isSuccess ? 'the ledger is clean' : NO_ANSWER}
          </div>
        ) : (
          <ul className={styles.list}>
            {alerts.map((alert, index) => (
              <AlertEntry
                key={`${alert.ts_nanos}-${alert.rule}-${alert.fp_value ?? index}`}
                alert={alert}
              />
            ))}
          </ul>
        )}
      </div>
    </CropFrame>
  )
}
