/**
 * ©AngelaMos | 2026
 * alert-feed.tsx
 */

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
