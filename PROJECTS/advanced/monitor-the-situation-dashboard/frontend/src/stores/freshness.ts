// ===================
// ©AngelaMos | 2026
// freshness.ts
//
// How long each live feed may be quiet before it counts as stale
//
// The live feeds are both prices, the ISS, and ws, which stands for the heartbeat
// of the WebSocket. The footer shows all of them, and each has a dot of its own
// in a panel or on the globe. With one limit both change at the same time.
//
// Key exports:
//   STALE_AFTER_MS - The limit of each feed in milliseconds
//   SourceKey - Names of the feeds
//
// Connects to:
//   StatusFooter.tsx - shows the state of every feed
//   BTCPanel.tsx, ETHPanel.tsx, ISSPanel.tsx - show that of their own
//   Globe.tsx - shows that of the heartbeat
// ===================

export type SourceKey = 'ws' | 'btc' | 'eth' | 'iss'

export const STALE_AFTER_MS: Readonly<Record<SourceKey, number>> = {
  ws: 12_000,
  btc: 60_000,
  eth: 60_000,
  iss: 30_000,
}
