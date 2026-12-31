// ===================
// © AngelaMos | 2026
// alert-feed.test.tsx
//
// Tests that the live feed can be read while it runs
//
// Each row has the time of its request. A new alert moves
// nobody who has scrolled down, whether the feed is still
// growing or has reached its limit and drops the oldest alert
// for each new one. The browser holds the place of a reader by
// the row that is in view, so an alert has to keep the element
// it has. Connects to components/alert-feed
// ===================
// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import type { WebSocketAlert } from '@/api/types'
import { ALERTS } from '@/config'
import { AlertFeed } from './alert-feed'

const SCROLLED_DOWN_PX = 120

const alertNumber = (id: number): WebSocketAlert => ({
  id: String(id),
  event: 'threat',
  timestamp: '2026-03-01T04:05:06Z',
  source_ip: '203.0.113.7',
  request_method: 'GET',
  request_path: `/attack/${id}`,
  query_string: '',
  threat_score: 0.85,
  severity: 'HIGH',
  component_scores: {},
})

const newestFirst = (newest: number, count: number): WebSocketAlert[] =>
  Array.from({ length: count }, (_, age) => alertNumber(newest - age))

const rowOf = (id: number): HTMLElement =>
  screen.getByText(`/attack/${id}`).parentElement as HTMLElement

afterEach(cleanup)

it('shows when, from where, and with which score', () => {
  render(<AlertFeed alerts={newestFirst(1, 1)} isConnected />)

  const row = rowOf(1).textContent
  const time = new Date(alertNumber(1).timestamp).toLocaleTimeString()
  expect(row).toBe(`${time}203.0.113.7GET/attack/1HIGH0.85`)
})

it.each([
  ['growing', 20, 21],
  ['full', ALERTS.MAX_ITEMS, ALERTS.MAX_ITEMS],
])('leaves a reader alone while it is %s', (_state, before, after) => {
  const feed = render(<AlertFeed alerts={newestFirst(100, before)} isConnected />)
  const list = rowOf(100).parentElement as HTMLElement
  const rowInView = rowOf(90)
  list.scrollTop = SCROLLED_DOWN_PX

  feed.rerender(<AlertFeed alerts={newestFirst(101, after)} isConnected />)

  expect(list.firstElementChild).toBe(rowOf(101))
  expect(list.scrollTop).toBe(SCROLLED_DOWN_PX)
  expect(rowOf(90)).toBe(rowInView)
})
