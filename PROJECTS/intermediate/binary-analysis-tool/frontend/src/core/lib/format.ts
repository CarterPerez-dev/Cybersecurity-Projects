// ===================
// © AngelaMos | 2026
// format.ts
//
// Display formatting utilities for binary analysis
// values
//
// formatBytes converts raw byte counts to human-readable
// strings (B/KB/MB/GB) using 1024-based units with two
// decimal places above bytes. formatHex renders an address
// ("0x1050") or a file offset (a number) as a zero-padded
// uppercase hex string (default 8 chars), through BigInt so
// that all 64 bits of an address survive. formatAnomaly
// writes a FormatAnomaly in one line, with its evidence as
// key=value and addresses in hex.
// truncateHash shortens SHA-256 digests to a display
// length (default 16 chars) with an ellipsis. copyTo
// Clipboard wraps the Clipboard API with a boolean
// success/failure return
//
// Connects to:
//   api/types       - FormatAnomaly
//   pages/analysis  - hex formatting, anomalies, hash
//                     display
//   pages/landing   - byte size display
// ===================

import type { FormatAnomaly } from '@/api/types'

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB'] as const
const BYTES_PER_UNIT = 1024
const DEFAULT_HEX_PAD = 8
const DEFAULT_HASH_DISPLAY_LENGTH = 16
const ADDRESS_FIELDS: readonly string[] = ['ep', 'offset']

export function formatBytes(bytes: number): string {
  let unitIndex = 0
  let value = bytes
  while (value >= BYTES_PER_UNIT && unitIndex < BYTE_UNITS.length - 1) {
    value /= BYTES_PER_UNIT
    unitIndex++
  }
  const decimals = unitIndex === 0 ? 0 : 2
  return `${value.toFixed(decimals)} ${BYTE_UNITS[unitIndex]}`
}

export function formatHex(
  value: string | number,
  pad: number = DEFAULT_HEX_PAD
): string {
  const digits = BigInt(value).toString(16).toUpperCase()
  return `0x${digits.padStart(pad, '0')}`
}

function formatEvidence([name, value]: [string, unknown]): string {
  const isAddress = ADDRESS_FIELDS.includes(name)
  if (isAddress && (typeof value === 'string' || typeof value === 'number')) {
    return `${name}=${formatHex(value)}`
  }
  if (typeof value === 'number' && !Number.isInteger(value)) {
    return `${name}=${value.toFixed(2)}`
  }
  return `${name}=${value}`
}

export function formatAnomaly(anomaly: FormatAnomaly): string {
  if (typeof anomaly === 'string') return anomaly
  return Object.entries(anomaly)
    .map(([kind, evidence]) => {
      const fields = Object.entries(evidence).map(formatEvidence)
      return `${kind}: ${fields.join(' ')}`
    })
    .join(', ')
}

export function truncateHash(
  hash: string,
  length: number = DEFAULT_HASH_DISPLAY_LENGTH
): string {
  if (hash.length <= length) return hash
  return `${hash.slice(0, length)}\u2026`
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}
