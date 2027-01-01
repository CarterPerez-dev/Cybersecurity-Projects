// ===================
// ©AngelaMos | 2026
// lifecycle.ts
//
// Live connection of the dashboard, which puts each event into the right store
//
// HANDLERS says what happens to the events of a topic, and its keys are the
// topics that the page asks for. Some events also go to the ticker, raise the
// banner or draw a ring on the globe. After a reconnect, the snapshot, the lists
// and the states of the collectors are loaded again.
//
// Key exports:
//   useDashboardLifecycle - Connects, and disconnects when the page is left
//
// Connects to:
//   ws.ts - the connection
//   snapshot.ts - the snapshot, from which the ticker gets its first items
//   cve.ts, latest.ts and twelve more stores - take the events
//   Dashboard.tsx - calls the hook
// ===================

import { type QueryClient, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { type Snapshot, useSnapshot } from '@/api/snapshot'
import {
  type BgpHijack,
  type CoinbaseTick,
  type CveEvent,
  type EarthquakePayload,
  type GdeltSpike,
  type IssPosition,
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
import { timestamp } from '@/stores/feed'
import { type SourceKey, useFreshness } from '@/stores/freshness'
import { useGlobeEvents } from '@/stores/globeEvents'
import { useHeartbeat } from '@/stores/heartbeat'
import { useKevStore } from '@/stores/kev'
import { useLatestEvents } from '@/stores/latest'
import { useNewsStore } from '@/stores/news'
import { useOutageStore } from '@/stores/outage'
import { usePrices } from '@/stores/prices'
import { useRansomwareStore, victimKey } from '@/stores/ransomware'
import { useTicker } from '@/stores/ticker'
import { useUIStore } from '@/stores/ui'

const WS_URL = '/api/v1/ws'
const GLOBE_RING_TTL_MS = 4_000
const GLOBE_EVICT_INTERVAL_MS = 5 * 60_000
const BANNER_MAGNITUDE = 6.5

const PRICE_SOURCES: Readonly<Record<string, SourceKey>> = {
  'BTC-USD': 'btc',
  'ETH-USD': 'eth',
}

type Handler = (data: unknown) => void

const HANDLERS: Readonly<Record<string, Handler>> = {
  heartbeat: handleHeartbeat,
  bgp_hijack: ifValid(isValidBgpHijack, handleHijack),
  coinbase_price: ifValid(isValidCoinbaseTick, handlePrice),
  cve_new: ifValid(isValidCveEvent, handleCve),
  earthquake: ifValid(isValidEarthquakePayload, handleEarthquake),
  gdelt_spike: ifValid(isValidGdeltSpike, handleSpike),
  internet_outage: ifValid(isValidInternetOutage, (outage) =>
    useOutageStore.getState().push(outage)
  ),
  iss_position: ifValid(isValidIssPosition, handleIss),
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
  const { data: snapshot, isFetching } = useSnapshot()
  const wsRef = useRef<ReturnType<typeof createDashboardWS> | null>(null)

  useEffect(() => {
    const ws = createDashboardWS({
      driver: () => browserDriver(WS_URL, TOPICS),
      topics: TOPICS,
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
    if (snapshot) seedTicker(snapshot)
  }, [snapshot])

  const newestHeadline = useNewsStore((s) => s.items[0])
  useEffect(() => {
    if (newestHeadline) tickHeadline(newestHeadline)
  }, [newestHeadline])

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

function seedTicker(snapshot: Snapshot): void {
  const { bgp_hijack, ransomware_victim, wiki_itn } = snapshot
  if (isValidRansomwareVictim(ransomware_victim)) tickVictim(ransomware_victim)
  if (isValidBgpHijack(bgp_hijack)) tickHijack(bgp_hijack)
  if (isValidWikiItn(wiki_itn)) tickHeadline(wiki_itn)
}

function handleHeartbeat(): void {
  useHeartbeat.getState().beat()
  useFreshness.getState().ping('ws')
}

function handleCve(cve: CveEvent): void {
  useCveStore.getState().push(cve)
  useTicker.getState().push({
    id: `cve-tick-${cve.CveID}`,
    source: 'CVE',
    headline: `${cve.CveID} · ${cve.Severity}`,
    ts: Date.now(),
  })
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
  tickVictim(victim)
}

function tickVictim(victim: RansomwareVictim): void {
  useTicker.getState().push({
    id: `rw-tick-${victimKey(victim)}`,
    source: 'RANSOM',
    headline: `${victim.group_name} · ${victim.post_title}`,
    ts: timestamp(victim.discovered),
  })
}

function handleHijack(hijack: BgpHijack): void {
  useBgpHijackStore.getState().push(hijack)
  tickHijack(hijack)
}

function tickHijack(hijack: BgpHijack): void {
  if (!hijack.hijackerAsn) return
  const prefixes = hijack.prefixes?.length ?? 0
  useTicker.getState().push({
    id: `bgp-tick-${hijack.id}`,
    source: 'BGP',
    headline: `ASN ${hijack.hijackerAsn} · ${prefixes} prefix${prefixes !== 1 ? 'es' : ''} hijacked`,
    ts: timestamp(hijack.detectedAt),
  })
}

function handleHeadline(headline: WikiItn): void {
  useNewsStore.getState().push(headline)
  tickHeadline(headline)
}

function tickHeadline(headline: WikiItn): void {
  useTicker.getState().push({
    id: `wiki-${headline.id}`,
    source: 'Wikipedia',
    headline: headline.text,
    ts: timestamp(headline.occurred_at),
  })
}

function handleSpike(spike: GdeltSpike): void {
  useTicker.getState().push({
    id: `gdelt-${spike.theme}-${spike.time}`,
    source: 'GDELT',
    headline: `${spike.theme} spike (z=${spike.zscore.toFixed(2)}, n=${spike.count})`,
    ts: timestamp(spike.time),
  })
}

function handleIss(position: IssPosition): void {
  useLatestEvents.getState().push('iss_position', position)
  useFreshness.getState().ping('iss')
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

function handlePrice(tick: CoinbaseTick): void {
  usePrices.getState().push(tick)
  const source = PRICE_SOURCES[tick.symbol]
  if (source) useFreshness.getState().ping(source)
}
