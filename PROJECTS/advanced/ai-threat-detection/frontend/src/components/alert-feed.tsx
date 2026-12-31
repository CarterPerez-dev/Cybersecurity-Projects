// ===================
// © AngelaMos | 2026
// alert-feed.tsx
//
// Live WebSocket alert feed with color-coded entries
//
// Renders a scrollable list of WebSocketAlert items with a
// connection status indicator dot (green connected, red
// disconnected). Each row displays formatted timestamp,
// source IP, HTTP method with color-coded SCSS class
// (GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS), request path with
// query string, SeverityBadge, and threat score. A feed that
// is too narrow to show enough of the path in one line, as on
// most laptops and on phones, takes two. New alerts
// arrive at the top. The scroll position is left to the
// browser: at the top the newest alert is in view, and the
// scroll anchoring of the browser holds the place of somebody
// who has scrolled down to read. Shows an empty-state
// message when no alerts are present. Connects to
// api/types/websocket.types, components/severity-badge,
// core/lib/request-target, pages/dashboard
// ===================

import type { WebSocketAlert } from '@/api/types'
import { requestTarget } from '@/core/lib'
import styles from './alert-feed.module.scss'
import { SeverityBadge } from './severity-badge'

interface AlertFeedProps {
  alerts: WebSocketAlert[]
  isConnected: boolean
  maxHeight?: string
}

function formatTime(timestamp: string): string {
  return new Date(timestamp).toLocaleTimeString()
}

const METHOD_STYLES: Record<string, string> = {
  GET: styles.methodGet,
  POST: styles.methodPost,
  PUT: styles.methodPut,
  DELETE: styles.methodDelete,
  PATCH: styles.methodPatch,
  HEAD: styles.methodHead,
  OPTIONS: styles.methodOptions,
}

export function AlertFeed({
  alerts,
  isConnected,
  maxHeight,
}: AlertFeedProps): React.ReactElement {
  return (
    <div className={styles.feed}>
      <div className={styles.header}>
        <h3 className={styles.title}>Live Alerts</h3>
        <span
          className={`${styles.status} ${isConnected ? styles.connected : styles.disconnected}`}
        />
      </div>

      <div className={styles.list} style={maxHeight ? { maxHeight } : undefined}>
        {alerts.length === 0 ? (
          <div className={styles.empty}>Waiting for alerts...</div>
        ) : (
          alerts.map((alert, i) => (
            <div
              key={alert.id ?? `${alert.timestamp}-${i}`}
              className={styles.row}
            >
              <span className={styles.time}>{formatTime(alert.timestamp)}</span>
              <span className={styles.ip}>{alert.source_ip}</span>
              <span
                className={`${styles.method} ${METHOD_STYLES[alert.request_method] ?? ''}`}
              >
                {alert.request_method}
              </span>
              <span className={styles.path}>
                {requestTarget(alert.request_path, alert.query_string)}
              </span>
              <SeverityBadge
                severity={alert.severity as 'HIGH' | 'MEDIUM' | 'LOW'}
              />
              <span className={styles.score}>
                {alert.threat_score.toFixed(2)}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
