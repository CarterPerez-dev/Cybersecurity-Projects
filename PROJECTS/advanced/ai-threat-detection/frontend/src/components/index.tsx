// ===================
// © AngelaMos | 2026
// index.tsx
//
// Barrel export for shared UI components
//
// Re-exports AlertFeed (live WebSocket alert stream),
// LoadError (message and retry for missing data),
// MethodBadge (color-coded HTTP method label),
// SeverityBadge (HIGH/MEDIUM/LOW indicator), StatCard
// (metric display with label and sublabel), and
// ThreatDetail (modal dialog for full threat inspection)
// ===================

export { AlertFeed } from './alert-feed'
export { LoadError } from './load-error'
export { MethodBadge } from './method-badge'
export { SeverityBadge } from './severity-badge'
export { StatCard } from './stat-card'
export { ThreatDetail } from './threat-detail'
