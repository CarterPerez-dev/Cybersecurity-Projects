// ===================
// © AngelaMos | 2026
// payload.test.tsx
//
// Tests that an analyst can see what an attacker sent, when,
// and from where
//
// Two attacks on one path differ only in the query string, so
// the threats table and the live feed show it behind the
// path, and the detail panel shows it in full together with
// the Referer, which can carry a payload as well. A request
// from a replayed log was sent long before it was detected.
// The table has the time of the request, like the live feed,
// and the detail panel has both. The panel also has the
// location of the client, and next to it a link to whoever
// published it, which both publishers demand. Connects to
// pages/threats, pages/dashboard, components/threat-detail,
// components/alert-feed, testing/api
// ===================
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import type { GeoInfo, ThreatEvent } from '@/api/types'
import { AlertFeed } from '@/components'
import { queryClient } from '@/core/api'
import { renderPage, serve } from '@/testing/api'
import { Component as Threats } from './threats'

const NOWHERE: GeoInfo = {
  country: null,
  country_name: null,
  city: null,
  lat: null,
  lon: null,
  asn: null,
  org: null,
  source: null,
}
const LOCATED: GeoInfo = {
  country: 'US',
  country_name: 'United States',
  city: 'Mountain View',
  lat: 37.422,
  lon: -122.085,
  asn: 15169,
  org: 'Google LLC',
  source: 'DB-IP',
}

const EVENT: ThreatEvent = {
  id: '3f0f6d3a-7f0e-4b0e-9d3c-2f6c2b1f9a10',
  created_at: '2026-12-22T15:00:00Z',
  requested_at: '2026-03-01T04:05:06Z',
  source_ip: '203.0.113.7',
  request_method: 'GET',
  request_path: '/search',
  query_string: 'q=%27%20OR%201=1--',
  status_code: 200,
  response_size: 512,
  referer: 'https://example.com/?code=***',
  user_agent: 'curl/8.11.1',
  threat_score: 0.85,
  severity: 'HIGH',
  component_scores: { SQL_INJECTION: 0.85 },
  geo: NOWHERE,
  matched_rules: ['SQL_INJECTION'],
  model_version: null,
  reviewed: false,
  review_label: null,
}
const TARGET = `${EVENT.request_path}?${EVENT.query_string}`
const SENT = new Date(EVENT.requested_at).toLocaleString()
const DETECTED = new Date(EVENT.created_at).toLocaleString()

const listThreats = (event: ThreatEvent): void => {
  serve(() => ({
    status: 200,
    data: { total: 1, limit: 50, offset: 0, items: [event] },
  }))
}

const openDetails = async (geo: GeoInfo): Promise<HTMLElement> => {
  listThreats({ ...EVENT, geo })
  renderPage(Threats)
  fireEvent.click(await screen.findByText(TARGET))
  return screen.getByRole('dialog')
}

afterEach(() => {
  cleanup()
  queryClient.clear()
})

describe('threats page', () => {
  it('shows the query behind the path, and all of it in the details', async () => {
    listThreats(EVENT)
    renderPage(Threats)

    fireEvent.click(await screen.findByText(TARGET))

    const details = screen.getByRole('dialog')
    expect(details.textContent).toContain(`Query${EVENT.query_string}`)
    expect(details.textContent).toContain(`Referer${EVENT.referer}`)
  })

  it('shows when the request was sent, and in the details when it was detected', async () => {
    listThreats(EVENT)
    renderPage(Threats)

    fireEvent.click(await screen.findByText(SENT))

    const details = screen.getByRole('dialog')
    expect(details.textContent).toContain(`Requested${SENT}`)
    expect(details.textContent).toContain(`Detected${DETECTED}`)
  })

  it('leaves out what the request did not have', async () => {
    listThreats({ ...EVENT, query_string: '', referer: '' })
    renderPage(Threats)

    fireEvent.click(await screen.findByText(EVENT.request_path))

    const details = screen.getByRole('dialog')
    expect(details.textContent).not.toContain('Query')
    expect(details.textContent).not.toContain('Referer')
  })
})

describe('location in the details', () => {
  it('names the place and the network', async () => {
    const details = await openDetails(LOCATED)

    expect(details.textContent).toContain('CountryUnited States (US)')
    expect(details.textContent).toContain('CityMountain View')
    expect(details.textContent).toContain('NetworkAS15169 Google LLC')
  })

  it.each([
    ['DB-IP', 'IP Geolocation by DB-IP', 'https://db-ip.com/'],
    [
      'MaxMind',
      'This product includes GeoLite Data created by MaxMind',
      'https://www.maxmind.com/',
    ],
  ] as const)('credits %s with a link', async (source, credit, url) => {
    await openDetails({ ...LOCATED, source })

    const links = screen.getAllByRole<HTMLAnchorElement>('link')
    expect(links.map(({ href }) => href)).toEqual([url])
    expect(links[0].textContent).toContain(credit)
  })

  it('makes do with a country code', async () => {
    const details = await openDetails({
      ...NOWHERE,
      country: 'US',
      source: 'MaxMind',
    })

    expect(details.textContent).toContain('CountryUS')
    expect(details.textContent).not.toContain('City')
    expect(details.textContent).not.toContain('Network')
    expect(screen.getByRole('link')).toBeDefined()
  })

  it('has a network without a place', async () => {
    const details = await openDetails({
      ...NOWHERE,
      asn: 15169,
      source: 'DB-IP',
    })

    expect(details.textContent).toContain('NetworkAS15169')
    expect(details.textContent).not.toContain('Country')
    expect(screen.getByRole('link')).toBeDefined()
  })

  it('is left out, with its credit, when there is none', async () => {
    const details = await openDetails(NOWHERE)

    expect(details.textContent).not.toContain('Geolocation')
    expect(screen.queryByRole('link')).toBeNull()
  })
})

describe('live feed', () => {
  it('shows the query behind the path', () => {
    render(
      <AlertFeed
        alerts={[
          {
            event: 'threat',
            timestamp: EVENT.created_at,
            source_ip: EVENT.source_ip,
            request_method: EVENT.request_method,
            request_path: EVENT.request_path,
            query_string: EVENT.query_string,
            threat_score: EVENT.threat_score,
            severity: EVENT.severity,
            component_scores: {},
          },
        ]}
        isConnected
      />
    )

    expect(screen.getByText(TARGET)).toBeDefined()
  })
})
