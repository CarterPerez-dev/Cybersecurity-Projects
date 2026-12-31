// ===================
// ©AngelaMos | 2026
// ethos-tokens.ts
//
// Colors, spacing and font sizes of the dashboard as constants for TypeScript
//
// Nothing imports them yet. The page uses the CSS variables in _tokens.scss, and
// there the four fg colors, everything in density and numXL have other values.
//
// Key exports:
//   colors, density, typeSizes - The constants
// ===================

export const colors = {
  bg: '#0a0a0a',
  bgPanel: '#0f0f0f',
  bgRowHover: '#141414',
  fg1: '#e5e5e5',
  fg2: '#a3a3a3',
  fg3: '#6b7280',
  fg4: '#404040',
  ok: '#4ade80',
  amber: '#f59e0b',
} as const

export const density = {
  rowPy: 4,
  rowPx: 8,
  lineHeightTight: 1.25,
  letterSpacingLabel: '0.08em',
} as const

export const typeSizes = {
  body: 10,
  label: 10,
  numL: 18,
  numXL: 25,
} as const
