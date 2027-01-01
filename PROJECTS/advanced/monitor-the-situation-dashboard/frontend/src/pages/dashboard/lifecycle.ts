// ===================
// ©AngelaMos | 2026
// lifecycle.ts
//
// Live connection of the dashboard, which puts each event into the right store
//
// HANDLERS says what happens to the events of a topic, and its keys are the
// topics that the page asks for. Some events also go to the ticker, raise the
// banner or draw a ring on the globe. After a reconnect, the snapshot, the lists
// and the states of the collectors are loaded again. The ticker follows four of
// the lists. It takes in their newest headline, victim and hijack, but no CVE
// that has not been announced. The items that it shows change with their rows.
//
// Key exports:
//   useDashboardLifecycle - Connects, and disconnects when the page is left
//
// Connects to:
//   ws.ts - the connection
//   snapshot.ts - tells when the snapshot is loading, which holds events back
//   cve.ts, latest.ts and eleven more stores - take the events
//   Dashboard.tsx - calls the hook
// ===================

import { type QueryClient, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { useSnapshot } from '@/api/snapshot'
import {
  type BgpHijack,
  type CveEvent,
  type EarthquakePayload,
  type GdeltSpike,
  isValidBgpHijack,
  isValidCoinbaseTick,
  isValidCveEvent,
  isValidDShieldData,
  isValidEarthquakePayload,
  isValidGdeltSpike,
  isValidInternetOutage,
  isValidIssPosition,
  isValidKevEntry,
  isValidRansomwareVictim,
  isValidSpaceWeatherData,
  isValidWikiItn,
  type KevEntry,
  type RansomwareVictim,
  type WikiItn,
} from '@/api/types'
import { browserDriver, createDashboardWS } from '@/api/ws'
import { QUERY_KEYS } from '@/config'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { useCveStore } from '@/stores/cve'
import { useEarthquakeStore } from '@/stores/earthquake'
import { type FeedStore, timestamp } from '@/stores/feed'
import { useGlobeEvents } from '@/stores/globeEvents'
import { useHeartbeat } from '@/stores/heartbeat'
import { useKevStore } from '@/stores/kev'
import { useLatestEvents } from '@/stores/latest'
import { useNewsStore } from '@/stores/news'
import { useOutageStore } from '@/stores/outage'
import { usePrices } from '@/stores/prices'
import { useRansomwareStore, victimKey } from '@/stores/ransomware'
import { type TickerItem, useTicker } from '@/stores/ticker'
import { useUIStore } from '@/stores/ui'

const WS_URL = '/api/v1/ws'
const GLOBE_RING_TTL_MS = 4_000
const GLOBE_EVICT_INTERVAL_MS = 5 * 60_000
const BANNER_MAGNITUDE = 6.5

type Handler = (data: unknown) => void

const HANDLERS: Readonly<Record<string, Handler>> = {
  heartbeat: () => useHeartbeat.getState().beat(),
  bgp_hijack: ifValid(isValidBgpHijack, handleHijack),
  coinbase_price: ifValid(isValidCoinbaseTick, (tick) =>
    usePrices.getState().push(tick)
  ),
  cve_new: ifValid(isValidCveEvent, handleCve),
  earthquake: ifValid(isValidEarthquakePayload, handleEarthquake),
  gdelt_spike: ifValid(isValidGdeltSpike, handleSpike),
  internet_outage: ifValid(isValidInternetOutage, (outage) =>
    useOutageStore.getState().push(outage)
  ),
  iss_position: ifValid(isValidIssPosition, (position) =>
    useLatestEvents.getState().push('iss_position', position)
  ),
  kev_added: ifValid(isValidKevEntry, handleKev),
  ransomware_victim: ifValid(isValidRansomwareVictim, handleVictim),
  scan_firehose: ifValid(isValidDShieldData, (scan) =>
    useLatestEvents.getState().push('scan_firehose', scan)
  ),
  space_weather: ifValid(isValidSpaceWeatherData, (weather) =>
    useLatestEvents.getState().push('space_weather', weather)
  ),
  wiki_itn: ifValid(isValidWikiItn, handleHeadline),
}

const TOPICS = Object.keys(HANDLERS)

export function useDashboardLifecycle(): void {
  const queryClient = useQueryClient()
  const { isFetching } = useSnapshot()
  const wsRef = useRef<ReturnType<typeof createDashboardWS> | null>(null)

  useEffect(() => {
    const ws = createDashboardWS({
      driver: () => browserDriver(WS_URL, TOPICS),
      onEvent: ({ ch, data }) => HANDLERS[ch]?.(data),
      onReconnect: () => reloadStoredData(queryClient),
    })
    wsRef.current = ws
    ws.connect()

    return () => {
      ws.disconnect()
      wsRef.current = null
    }
  }, [queryClient])

  useEffect(() => {
    const { load, reword } = useTicker.getState()
    const stops = [
      followInTicker(useNewsStore, headlineItem, load),
      followInTicker(useRansomwareStore, victimItem, load),
      followInTicker(useBgpHijackStore, hijackItem, load),
      followInTicker(useCveStore, cveItem, reword),
    ]
    return () => {
      for (const stop of stops) stop()
    }
  }, [])

  useEffect(() => {
    if (isFetching) wsRef.current?.hold()
    else wsRef.current?.setReady()
  }, [isFetching])

  useEffect(() => {
    const id = setInterval(() => {
      useGlobeEvents.getState().evict(Date.now())
    }, GLOBE_EVICT_INTERVAL_MS)
    return () => clearInterval(id)
  }, [])
}

function reloadStoredData(queryClient: QueryClient): void {
  for (const queryKey of [
    QUERY_KEYS.SNAPSHOT,
    QUERY_KEYS.INTEL.ALL,
    QUERY_KEYS.COLLECTORS,
  ]) {
    void queryClient.invalidateQueries({ queryKey })
  }
}

function ifValid<T>(
  isValid: (data: unknown) => data is T,
  handle: (data: T) => void
): Handler {
  return (data) => {
    if (isValid(data)) handle(data)
  }
}

function followInTicker<T>(
  feed: FeedStore<T>,
  toItem: (row: T) => TickerItem | undefined,
  show: (rows: TickerItem[]) => void
): () => void {
  const update = (): void =>
    show(feed.getState().items.flatMap((row) => toItem(row) ?? []))

  update()
  return feed.subscribe(update)
}

function tick(item: TickerItem | undefined): void {
  if (item) useTicker.getState().push(item)
}

function handleCve(cve: CveEvent): void {
  useCveStore.getState().push(cve)
  tick({ ...cveItem(cve), ts: Date.now() })
}

function cveItem(cve: CveEvent): TickerItem {
  return {
    id: `cve-tick-${cve.CveID}`,
    source: 'CVE',
    headline: [cve.CveID, cve.Severity].filter(Boolean).join(' · '),
    ts: timestamp(cve.LastModified),
  }
}

function handleKev(entry: KevEntry): void {
  useKevStore.getState().push(entry)
  useUIStore.getState().showAlert({
    id: `kev-${entry.cveID}`,
    message: `${entry.cveID} added to CISA KEV · ${entry.vendorProject} ${entry.product}`,
  })
}

function handleVictim(victim: RansomwareVictim): void {
  useRansomwareStore.getState().push(victim)
  tick(victimItem(victim))
}

function victimItem(victim: RansomwareVictim): TickerItem {
  return {
    id: `rw-tick-${victimKey(victim)}`,
    source: 'RANSOM',
    headline: `${victim.group_name} · ${victim.post_title}`,
    ts: timestamp(victim.discovered),
  }
}

function handleHijack(hijack: BgpHijack): void {
  useBgpHijackStore.getState().push(hijack)
  tick(hijackItem(hijack))
}

function hijackItem(hijack: BgpHijack): TickerItem | undefined {
  if (!hijack.hijackerAsn) return undefined
  const prefixes = hijack.prefixes?.length ?? 0
  return {
    id: `bgp-tick-${hijack.id}`,
    source: 'BGP',
    headline: `ASN ${hijack.hijackerAsn} · ${prefixes} prefix${prefixes !== 1 ? 'es' : ''} hijacked`,
    ts: timestamp(hijack.detectedAt),
  }
}

function handleHeadline(headline: WikiItn): void {
  useNewsStore.getState().push(headline)
  tick(headlineItem(headline))
}

function headlineItem(headline: WikiItn): TickerItem {
  return {
    id: `wiki-${headline.id}`,
    source: 'Wikipedia',
    headline: headline.text,
    ts: timestamp(headline.occurred_at),
  }
}

function handleSpike(spike: GdeltSpike): void {
  tick({
    id: `gdelt-${spike.theme}-${spike.time}`,
    source: 'GDELT',
    headline: `${spike.theme} spike (z=${spike.zscore.toFixed(2)}, n=${spike.count})`,
    ts: timestamp(spike.time),
  })
}

function handleEarthquake(quake: EarthquakePayload): void {
  useEarthquakeStore.getState().push(quake)

  const magnitude = quake.properties?.mag ?? 0
  if (magnitude >= BANNER_MAGNITUDE) {
    useUIStore.getState().showAlert({
      id: `quake-${quake.id}`,
      message: `M${magnitude.toFixed(1)} earthquake · ${quake.properties?.place ?? 'unknown location'}`,
    })
  }

  const [lng, lat] = quake.geometry?.coordinates ?? []
  if (lat === undefined || lng === undefined) return
  const now = Date.now()
  useGlobeEvents.getState().pushRing({
    id: `eq-ring-${quake.id}-${now}`,
    lat,
    lng,
    emittedAt: now,
    ttlMs: GLOBE_RING_TTL_MS,
  })
}
