// ===================
// ©AngelaMos | 2026
// event-feed.tsx
//
// List of the 15 newest live events: time, service, type and address
//
// They come over the WebSocket and not from the database, so the list is empty
// again after a reload of the page. Until the first event arrives it says
// AWAITING SIGNAL, also when there is no connection. Only the header of the
// page shows that.
//
// Connects to:
//   websocket.store.ts - receives the events and keeps them
//   service-badge.tsx - shows the service
//   index.tsx (dashboard) - has it under Live Feed
//   shell.tsx - has the header with the state of the connection
// ===================

import { useWebSocketStore } from '@/core/lib/websocket.store'
import styles from './event-feed.module.scss'
import { ServiceBadge } from './service-badge'

const MAX_VISIBLE = 15

export function EventFeed() {
  const events = useWebSocketStore((s) => s.events)
  const visible = events.slice(0, MAX_VISIBLE)

  if (visible.length === 0) {
    return <div className={styles.empty}>AWAITING SIGNAL ...</div>
  }

  return (
    <div className={styles.feed}>
      {visible.map((ev) => (
        <div key={ev.id} className={styles.entry}>
          <span className={styles.time}>
            {new Date(ev.timestamp).toLocaleTimeString()}
          </span>
          <ServiceBadge service={ev.service_type} />
          <span className={styles.type}>{ev.event_type}</span>
          <span className={styles.ip}>{ev.source_ip}</span>
        </div>
      ))}
    </div>
  )
}
