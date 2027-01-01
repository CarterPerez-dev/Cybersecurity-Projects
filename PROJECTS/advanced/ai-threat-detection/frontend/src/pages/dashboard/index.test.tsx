// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests that the numbers on the dashboard say what they count
//
// A scan makes thousands of requests and is stored once every
// ten minutes, so more threats are detected than stored, and
// the severities are those of the stored ones. Requests below
// MEDIUM are neither, and a zero for them would read as if
// there were none. Connects to pages/dashboard,
// components/stat-card, testing/api
// ===================
// @vitest-environment jsdom

import { cleanup, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { API_ENDPOINTS } from '@/config'
import { queryClient } from '@/core/api'
import { renderPage, serve } from '@/testing/api'
import { Component as Dashboard } from '.'

const MODEL_STATUS = {
  models_loaded: true,
  detection_mode: 'hybrid',
  active_models: [],
  last_retrain: null,
}

const open = async (
  threats_detected: number,
  high: number,
  medium: number
): Promise<void> => {
  const stats = {
    time_range: '24h',
    threats_stored: high + medium,
    threats_detected,
    severity_breakdown: { high, medium, low: 0 },
    top_source_ips: [{ source_ip: '203.0.113.7', count: 17 }],
    top_attacked_paths: [{ path: '/wp-login.php', count: 23 }],
  }
  serve((url) => ({
    status: 200,
    data: url === API_ENDPOINTS.STATS ? stats : MODEL_STATUS,
  }))
  renderPage(Dashboard)
  await screen.findByText('hybrid')
}

const block = (text: string): string =>
  screen.getByText(text).parentElement?.textContent ?? ''

beforeEach(() => {
  vi.stubGlobal(
    'WebSocket',
    class {
      close(): void {}
    }
  )
})

afterEach(() => {
  cleanup()
  queryClient.clear()
  vi.unstubAllGlobals()
})

it('tells detected threats from stored ones', async () => {
  await open(1284, 30, 11)

  expect(block('Threats Detected')).toContain('1284')
  expect(block('Threats Stored')).toContain('41')
  expect(block('High Severity')).toContain('30High Severityof 41 stored')
})

it('counts only severities that are stored', async () => {
  await open(41, 30, 11)

  expect(screen.getByText('High: 30')).toBeDefined()
  expect(screen.getByText('Medium: 11')).toBeDefined()
  expect(screen.queryByText(/^Low/)).toBeNull()
})

it('does not deny threats that were detected but not stored', async () => {
  await open(40, 0, 0)

  expect(screen.queryByText('No threats detected')).toBeNull()
  expect(screen.getByText('No threats stored')).toBeDefined()
})

it('ranks the clients and the paths', async () => {
  await open(41, 30, 11)

  expect(block('Top Source IPs')).toContain('203.0.113.717')
  expect(block('Top Attacked Paths')).toContain('/wp-login.php23')
})
