// ©AngelaMos | 2026
// geo-credit.tsx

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
