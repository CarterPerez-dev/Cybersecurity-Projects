// ===================
// ©AngelaMos | 2026
// geo-credit.tsx
//
// Links to the sources of the stored locations
//
// DB-IP and MaxMind want a credit on every page that shows their data, so a
// page with a location has to include this component. The backend knows the
// sources and sends a text and a link for each. As long as there are none, or
// they could not be loaded, nothing is drawn.
//
// Connects to:
//   useGeo.ts - useGeoCredits() loads the credits and renews them every minute
//   lookup.go - has the texts and the links
//   index.tsx (dashboard) - shows it below the map
//   index.tsx (attackers), detail.tsx (attackers) - show it at the end
//   locations.test.tsx - checks these three pages
// ===================

import { useGeoCredits } from '@/api/hooks'
import styles from './geo-credit.module.scss'

export function GeoCredit() {
  const { data: credits } = useGeoCredits()

  if (!credits?.length) return null

  return (
    <p className={styles.credits}>
      {credits.map(({ text, url }) => (
        <a
          key={url}
          className={styles.credit}
          href={url}
          target="_blank"
          rel="noreferrer"
        >
          {text}
        </a>
      ))}
    </p>
  )
}
