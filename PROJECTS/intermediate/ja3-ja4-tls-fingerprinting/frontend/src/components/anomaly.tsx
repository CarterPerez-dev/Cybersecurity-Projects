// ===================
// ©AngelaMos | 2026
// anomaly.tsx
//
// Panel with the latest alerts of ua_mismatch, known_bad and os_mismatch
//
// It asks the server for these three alone, because a page of all alerts fills
// up with first_seen. An all-clear here says nothing about fp_rotation and
// monoculture. The panel only gives it if the last request was answered.
//
// Key components:
//   AnomalyHighlights - Takes a class name, and loads the alerts itself
//
// Connects to:
//   index.tsx (scope) - shows it beside the live stream
//   index.ts (hooks) - useRecentAlerts() loads the alerts
//   atoms.tsx, marks.tsx - have the tag, the frame and the reticle
// ===================

import { useRecentAlerts } from '@/api/hooks'
import { type Alert, formatClock, type Rule } from '@/api/types'
import { LIVE, NO_ANSWER } from '@/config'
import styles from './anomaly.module.scss'
import { SeverityTag } from './atoms'
import { cx } from './cx'
import { CropFrame, Reticle } from './marks'

const LOUD: Rule[] = ['ua_mismatch', 'known_bad', 'os_mismatch']

const HEADLINE: Record<Rule, string> = {
  ua_mismatch: 'the user-agent is lying',
  known_bad: 'known-bad fingerprint',
  os_mismatch: 'the stack betrays the os',
  first_seen: 'first sighting',
  fp_rotation: 'identity rotation',
  monoculture: 'one toolkit, many hosts',
}

export function AnomalyHighlights({
  className,
}: {
  className?: string
}): React.ReactElement {
  const { data, isSuccess } = useRecentAlerts(LIVE.ANOMALY_PAGE, LOUD)
  const loud = data ?? []

  return (
    <CropFrame
      label="anomaly // the lie the scan caught"
      tone={loud.length > 0 ? 'hot' : 'cold'}
      className={cx(styles.frame, className)}
    >
      <div className={cx(styles.body, loud.length > 0 && styles.armed)}>
        {loud.length === 0 ? (
          <div className={styles.clean}>
            <Reticle className={styles.reticle} />
            <div className={styles.cleanLine}>
              {isSuccess ? 'no contradiction on the wire' : NO_ANSWER}
            </div>
            <div className={styles.cleanSub}>
              {isSuccess
                ? 'every handshake agrees with what it claims to be'
                : 'until then nothing is known about the wire'}
            </div>
          </div>
        ) : (
          loud.map((alert, index) => (
            <AnomalyCard key={`${alert.ts_nanos}-${index}`} alert={alert} />
          ))
        )}
      </div>
    </CropFrame>
  )
}

function AnomalyCard({ alert }: { alert: Alert }): React.ReactElement {
  return (
    <article className={styles.card} data-sev={alert.severity}>
      <div className={styles.top}>
        <span className={styles.headline}>{HEADLINE[alert.rule]}</span>
        <SeverityTag severity={alert.severity} />
      </div>
      <div className={styles.subject}>{alert.ip ?? 'no source address'}</div>
      <p className={styles.evidence}>{alert.detail}</p>
      <div className={styles.foot}>
        <span className={styles.rule}>{alert.rule}</span>
        <span className={styles.time}>{formatClock(alert.ts_nanos)}</span>
      </div>
    </article>
  )
}
