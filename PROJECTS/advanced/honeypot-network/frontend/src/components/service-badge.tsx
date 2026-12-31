// ===================
// ©AngelaMos | 2026
// service-badge.tsx
//
// Name of a service in capital letters, with a thin frame around it
//
// Connects to:
//   event-feed.tsx - shows one for each live event
//   index.tsx (events), index.tsx (sessions) - show one in each row
//   detail.tsx (sessions) - shows the service of the session
// ===================

import type { ServiceType } from '@/api/types'
import styles from './service-badge.module.scss'

interface ServiceBadgeProps {
  service: ServiceType
}

export function ServiceBadge({ service }: ServiceBadgeProps) {
  return <span className={styles.badge}>{service.toUpperCase()}</span>
}
