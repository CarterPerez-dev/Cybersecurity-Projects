// ===================
// © AngelaMos | 2026
// index.test.tsx
//
// Tests that the threats page asks the API for what was
// chosen on it
//
// The table is empty until an answer has arrived, so a filter
// that is applied after each character would say again and
// again that there is nothing. It is applied once, when the
// typing pauses. An address finds longer ones as well, whose
// threats must not be taken for its own, so the table says
// where they begin, on whichever page that is. The backend
// stores HIGH and MEDIUM threats,
// and no filter may promise others. Connects to
// pages/threats, testing/api, config
// ===================
// @vitest-environment jsdom

import { act, cleanup, fireEvent, screen } from '@testing-library/react'
import type { InternalAxiosRequestConfig } from 'axios'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ThreatEvent } from '@/api/types'
import { FILTERS, PAGINATION } from '@/config'
import { queryClient } from '@/core/api'
import { renderPage, serve } from '@/testing/api'
import { Component as Threats } from '.'

const TOTAL = 120
const FIRST_PAGE = { limit: PAGINATION.DEFAULT_LIMIT, offset: 0 }
const NETWORK = '203.0.113'
const DIVIDER = 'Addresses that begin like .7'

const threatFrom = (source_ip: string, number: number): ThreatEvent => ({
  id: `3f0f6d3a-7f0e-4b0e-9d3c-${String(number).padStart(12, '0')}`,
  created_at: '2026-12-22T15:00:00Z',
  requested_at: '2026-12-22T15:00:00Z',
  source_ip,
  request_method: 'GET',
  request_path: '/search',
  query_string: '',
  status_code: 200,
  response_size: 512,
  referer: '',
  user_agent: 'curl/8.11.1',
  threat_score: 0.85,
  severity: 'HIGH',
  component_scores: {},
  geo: {
    country: null,
    country_name: null,
    city: null,
    lat: null,
    lon: null,
    asn: null,
    org: null,
    source: null,
  },
  matched_rules: null,
  model_version: null,
  reviewed: false,
  review_label: null,
})

let requests: InternalAxiosRequestConfig[]

const wait = (milliseconds: number): Promise<void> =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(milliseconds)
  })

const type = (address: string): boolean =>
  fireEvent.change(screen.getByRole('textbox'), { target: { value: address } })

const press = async (name: string): Promise<void> => {
  fireEvent.click(screen.getByRole('button', { name }))
  await wait(1)
}

const canPress = (name: string): boolean =>
  !screen.getByRole<HTMLButtonElement>('button', { name }).disabled

const listed = (): string[] =>
  screen
    .getAllByRole<HTMLTableRowElement>('row')
    .slice(1)
    .map(({ cells }) => cells[cells.length === 1 ? 0 : 1].textContent)
    .map((text) => text.replace(NETWORK, ''))

beforeEach(async () => {
  vi.useFakeTimers()
  requests = serve(() => ({
    status: 200,
    data: { ...FIRST_PAGE, total: TOTAL, items: [] },
  }))
  renderPage(Threats)
  await wait(FILTERS.TYPING_PAUSE_MS)
})

afterEach(() => {
  cleanup()
  queryClient.clear()
  vi.useRealTimers()
})

it('starts with the newest threats, whoever sent them', () => {
  expect(requests.map(({ params }) => params)).toEqual([FIRST_PAGE])
})

describe('source address', () => {
  it('is asked for once, when the typing pauses', async () => {
    for (const typed of ['2', '203', '203.0.113', ' 203.0.113.7 ']) {
      type(typed)
      await wait(FILTERS.TYPING_PAUSE_MS - 1)
    }
    expect(requests).toHaveLength(1)

    await wait(1)

    expect(requests).toHaveLength(2)
    expect(requests[1].params).toEqual({
      ...FIRST_PAGE,
      source_ip: '203.0.113.7',
    })
  })

  it('leads back to the first page', async () => {
    await press('Next')

    type('203')
    await wait(FILTERS.TYPING_PAUSE_MS)

    expect(requests.at(-1)?.params).toEqual({ ...FIRST_PAGE, source_ip: '203' })
  })

  it.each([
    ['behind its own threats', 2, 0, ['.7', '.7', DIVIDER, '.77', '.70']],
    ['at the top if it has none', 0, 0, [DIVIDER, '.77', '.70', '.71']],
    ['on a later page', 51, 1, ['.7', DIVIDER, '.77', '.70']],
    ['nowhere on a page before that', 60, 1, ['.7', '.7', '.7']],
    ['nowhere if it is not complete', null, 0, ['.7', '.77', '.7']],
  ])(
    'is separated from longer ones %s',
    async (_name, exact, turns, expected) => {
      const items = expected
        .filter((text) => text !== DIVIDER)
        .map((end, i) => threatFrom(`${NETWORK}${end}`, i))
      const data = { ...FIRST_PAGE, total: TOTAL, exact, items }
      serve(() => ({ status: 200, data }))

      type(`${NETWORK}.7`)
      await wait(FILTERS.TYPING_PAUSE_MS)
      await wait(1)
      for (let i = 0; i < turns; i += 1) await press('Next')

      expect(listed()).toEqual(expected)
    }
  )
})

describe('severity', () => {
  it('can be any that is stored', () => {
    const options = screen.getAllByRole<HTMLOptionElement>('option')

    expect(options.map(({ value }) => value)).toEqual(['ALL', 'HIGH', 'MEDIUM'])
  })

  it('is sent, and leads back to the first page', async () => {
    await press('Next')

    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'HIGH' } })
    await wait(1)

    expect(requests.at(-1)?.params).toEqual({ ...FIRST_PAGE, severity: 'HIGH' })
  })
})

describe('pages', () => {
  it('can be turned from the first to the last and back', async () => {
    expect(screen.getByText('1–50 of 120')).toBeDefined()
    expect(canPress('Previous')).toBe(false)

    await press('Next')
    expect(requests.at(-1)?.params).toEqual({ ...FIRST_PAGE, offset: 50 })
    expect(screen.getByText('51–100 of 120')).toBeDefined()

    await press('Next')
    expect(requests.at(-1)?.params).toEqual({ ...FIRST_PAGE, offset: 100 })
    expect(screen.getByText('101–120 of 120')).toBeDefined()
    expect(canPress('Next')).toBe(false)

    await press('Previous')
    expect(screen.getByText('51–100 of 120')).toBeDefined()
  })
})
