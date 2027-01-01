// ===================
// ©AngelaMos | 2026
// detail.tsx
//
// Page about one attacker: its location, network, tool and numbers
//
// The id in the address is that of the database row, not the IP address. The
// row for tags does not appear so far, because the backend stores no tags for
// an attacker.
//
// Key components:
//   AttackerDetailPage - takes the id from the URL and lists the fields
//
// Connects to:
//   router.tsx - shows it under /attackers/:id
//   index.tsx (attackers) - links to it
//   useAttackers.ts - useAttacker() loads the attacker
//   geo-credit.tsx - links to the sources of the location
//   locations.test.tsx - checks those links
// ===================

import { Link, useParams } from 'react-router-dom'
import { useAttacker } from '@/api/hooks'
import { GeoCredit } from '@/components/geo-credit'
import { LoadState } from '@/components/load-state'
import styles from './attackers.module.scss'

export function AttackerDetailPage() {
  const { id } = useParams<{ id: string }>()
  const { data: attacker, failureReason } = useAttacker(Number(id))

  if (!attacker) {
    return <LoadState error={failureReason} />
  }

  const { geo } = attacker
  const rows = [
    {
      label: 'COUNTRY',
      value: geo.country_code ? `${geo.country} (${geo.country_code})` : '\u2014',
    },
    { label: 'CITY', value: geo.city || '\u2014' },
    {
      label: 'ASN / ORG',
      value: geo.asn ? `AS${geo.asn} ${geo.org}` : '\u2014',
    },
    {
      label: 'TOTAL EVENTS',
      value: attacker.total_events.toLocaleString(),
    },
    { label: 'SESSIONS', value: String(attacker.total_sessions) },
    { label: 'TOOL FAMILY', value: attacker.tool_family || '\u2014' },
    {
      label: 'FIRST SEEN',
      value: new Date(attacker.first_seen).toLocaleString(),
    },
    {
      label: 'LAST SEEN',
      value: new Date(attacker.last_seen).toLocaleString(),
    },
  ]

  return (
    <div className={styles.page}>
      <Link to="/attackers" className={styles.back}>
        &#8592; ATTACKERS
      </Link>

      <h1 className={styles.detailTitle}>{attacker.ip}</h1>

      <div className={styles.dossier}>
        {rows.map((row) => (
          <div key={row.label} className={styles.dossierRow}>
            <span className={styles.dossierLabel}>{row.label}</span>
            <span className={styles.dossierValue}>{row.value}</span>
          </div>
        ))}

        {attacker.tags && attacker.tags.length > 0 && (
          <div className={styles.dossierRow}>
            <span className={styles.dossierLabel}>TAGS</span>
            <span className={styles.dossierValue}>
              <span className={styles.tags}>
                {attacker.tags.map((tag) => (
                  <span key={tag} className={styles.tag}>
                    {tag}
                  </span>
                ))}
              </span>
            </span>
          </div>
        )}
      </div>

      <GeoCredit />
    </div>
  )
}
