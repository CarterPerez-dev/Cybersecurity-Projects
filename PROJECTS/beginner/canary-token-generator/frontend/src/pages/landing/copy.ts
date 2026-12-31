// ===================
// ©AngelaMos | 2026
// copy.ts
//
// Texts of the landing page
//
// The cards of the token types show TOKEN_BLURB. The API sends descriptions as
// well (types.go), but the form does not show them.
//
// Key exports:
//   PAGE_COPY - Headlines, sections and buttons of the form and the result
//   TOKEN_BLURB - One text for each token type
//   ARTIFACT_LABEL - Heading for each kind of artifact
//
// Connects to:
//   index.tsx, result.tsx - show PAGE_COPY, and result.tsx also ARTIFACT_LABEL
//   type-picker.tsx - shows TOKEN_BLURB
//   landing.test.tsx - expects parts of SUBMIT_NOTE word for word
// ===================

import type { TokenType } from '@/api'

export const PAGE_COPY = {
  HEADLINE: 'CANARIES',
  HEADLINE_LATIN: 'Serinus Canaria · token-form (n.)',
  HEADLINE_PURPOSE:
    'Field-deployable trip-wires for the quiet hours. Each specimen waits in place, reports when touched, and leaves a forensic note behind.',
  STRIP_FIELD_STATION: 'FIELD STATION',
  STRIP_ISSUE: 'ISSUE',
  STRIP_VOLUME: 'SPEC.003',
  SECTION_01_INDEX: '01 / SPECIES',
  SECTION_01_TITLE: 'SELECT SPECIES',
  SECTION_01_BODY:
    'Each type lives in a different habitat. Pick the one that fits where the trap will be set.',
  CATALOG_ERROR: 'Could not load the species catalog.',
  SECTION_02_INDEX: '02 / FIELD LABEL',
  SECTION_02_TITLE: 'ANNOTATE THE SPECIMEN',
  SECTION_02_BODY:
    'A short note describing where this specimen will be deployed. You will see it again when the trap reports.',
  SECTION_03_INDEX: '03 / ALERT ROUTE',
  SECTION_03_TITLE: 'ROUTE THE REPORT',
  SECTION_03_BODY:
    'When the trap is touched, where should the message land? Choose one channel.',
  SECTION_04_INDEX: '04 / SPECIES CONFIG',
  SECTION_05_INDEX: '05 / VERIFY',
  SECTION_05_BODY:
    'A one-touch human check from Cloudflare. Skipped in development.',
  VERIFY_ERROR:
    'Could not load the check from challenges.cloudflare.com. An ad blocker or the network may be in the way.',
  RETRY_LABEL: 'Try again',
  SUBMIT_NOTE:
    'This server stores your alert channel details and every hit on the token. Whoever runs it can read them.',
  SUBMIT_LABEL: 'Release specimen',
  ISSUE_ANOTHER_LABEL: 'Release another',
  RESULT_HEADLINE: 'SPECIMEN ISSUED',
  RESULT_BODY:
    'The trap is live. Save the manage URL and keep it private: it is the only link that can delete this dossier. Alerts carry a read-only one.',
} as const

export const TOKEN_BLURB: Record<TokenType, string> = {
  webbug:
    'A small visible picture. Embed anywhere an <img> works — emails, wiki pages, slide decks.',
  slowredirect:
    'A redirect that pauses to fingerprint the visitor before delivering them. Drop-in short link replacement.',
  docx: 'A Word document that phones home when the editor loads the linked image in its footer.',
  pdf: 'A PDF whose embedded URI action fires in Adobe Reader. Quiet against Chromium / PDF.js.',
  kubeconfig:
    'A kubeconfig pointing at a fake Kubernetes API. kubectl calls trigger and are recorded with their verb + path.',
  envfile:
    'A plausible-looking .env file with bait credentials and one disguised canary URL.',
  mysql:
    'A fake MySQL server that answers the handshake, captures the username, then 1045 ACCESS DENIED.',
}

export const ARTIFACT_LABEL = {
  url: 'TRIGGER URL',
  file: 'DOWNLOAD',
  text: 'CONTENT',
  connection_string: 'CONNECTION STRING',
} as const
