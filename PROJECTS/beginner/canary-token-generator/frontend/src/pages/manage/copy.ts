// ===================
// ©AngelaMos | 2026
// copy.ts
//
// Texts of the manage page, and the credit for the locations it shows
//
// DB-IP and MaxMind each ask for the words and the link in GEO_CREDIT wherever
// their data is shown, so they have to stay as they are.
//
// Key exports:
//   MANAGE_COPY - Headlines, explanations and buttons
//   ERROR_HEADLINE - Headline for the errors that say what is wrong
//   GEO_CREDIT - What to show for each source of locations
//   NOTIFY_TONE - Color of the badge for each status of an alert
//
// Connects to:
//   index.tsx - shows the texts and the credits
//   event-row.tsx - colors the badge
//   errors.ts - has the codes, and the text below the headline of an error
//   manage.test.tsx - looks for these texts on the page
// ===================

import type { GeoSource } from '@/api'
import { ApiErrorCode } from '@/core/api'

export const MANAGE_COPY = {
  HEADLINE_QUIET: 'NO MOVEMENT YET',
  HEADLINE_LIVE: 'TRAP TRIPPED',
  HEADLINE_DISABLED: 'TRAP MUTED',
  PURPOSE_QUIET:
    'The specimen is in place. Nothing has touched it. Keep this page bookmarked — alerts will fire when something does.',
  PURPOSE_LIVE:
    'At least one visitor has tripped the trap. Below are the recorded events, newest first.',
  PURPOSE_DISABLED:
    'This specimen still records events for forensic continuity, but no alerts are dispatched. Re-enable it through the admin API if needed.',
  EVENT_LOG_TITLE: 'EVENT LOG',
  EVENT_LOG_EMPTY:
    'No events recorded yet. When something touches the trap, it will appear here.',
  EVENT_LOG_LOST:
    'The trap was touched, but the details could not be stored. The server log says why.',
  EVENT_LOAD_MORE: 'Load older events',
  EVENT_DETAILS: 'more details',
  LOADING: 'fetching specimen record…',
  LOADING_AGAIN: 'trying again…',
  DELETE_TITLE: 'TERMINATE SPECIMEN',
  DELETE_BODY:
    'Cascade-deletes this specimen and every event recorded against it. The trap will no longer fire alerts. This action cannot be undone.',
  DELETE_CONFIRM: 'Terminate',
  DELETE_CANCEL: 'Keep alive',
  DELETE_ARM: 'Mark for termination',
  READ_ONLY: 'read only',
  BACK_TO_INTAKE: 'New specimen',
  NOT_FOUND_HEADLINE: 'DOSSIER NOT FOUND',
  NOT_FOUND_BODY:
    'The manage ID does not correspond to an active specimen. It may have been terminated or the URL may be malformed.',
  ERROR_HEADLINE: 'ARCHIVE FAILED',
} as const

export const ERROR_HEADLINE: Partial<Record<string, string>> = {
  [ApiErrorCode.NETWORK_ERROR]: 'CANNOT REACH ARCHIVE',
  [ApiErrorCode.SERVICE_UNAVAILABLE]: 'ARCHIVE IS OFFLINE',
  [ApiErrorCode.PARSE_ERROR]: 'CANNOT READ ARCHIVE',
  [ApiErrorCode.RATE_LIMITED]: 'TOO MANY REQUESTS',
}

export const GEO_CREDIT: Record<GeoSource, { text: string; href: string }> = {
  dbip: {
    text: 'IP Geolocation by DB-IP',
    href: 'https://db-ip.com',
  },
  maxmind: {
    text: 'This product includes GeoLite Data created by MaxMind',
    href: 'https://www.maxmind.com',
  },
}

export const NOTIFY_TONE = {
  sent: 'signal',
  pending: 'paper',
  failed: 'alarm',
  deduped: 'paper',
  muted: 'paper',
} as const
