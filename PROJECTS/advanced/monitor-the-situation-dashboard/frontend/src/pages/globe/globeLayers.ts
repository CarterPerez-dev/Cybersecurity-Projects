// ===================
// ©AngelaMos | 2026
// globeLayers.ts
//
// Hooks that compute the points and the rings on the globe
//
// The ISS and every earthquake have a point of their own. Victims, outages,
// hijacks and scan sources have one per type and country. All points of a country
// stand in the same place, and the flatter ones are wider, so each can be seen. A
// point disappears when it is older than the lifetime of its type.
//
// Key exports:
//   useGlobePoints, useGlobeRings - The points, and the rings of new earthquakes
//
// Connects to:
//   earthquake.ts, ransomware.ts, outage.ts, bgpHijack.ts - stores of the lists
//   useDShieldData.ts, useIssPosition.ts - the scan sources and the ISS
//   globeEvents.ts, countryCentroids.ts - the rings, and the place of a country
//   Globe.tsx - draws the points and the rings
// ===================

import { useMemo } from 'react'
import { useDShieldData, useIssPosition } from '@/api/hooks'
import { type EarthquakePayload, hijackCountry } from '@/api/types'
import { getCentroid } from '@/lib/countryCentroids'
import { useNow } from '@/lib/useNow'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { useEarthquakeStore } from '@/stores/earthquake'
import { timestamp } from '@/stores/feed'
import { useGlobeEvents } from '@/stores/globeEvents'
import { useOutageStore } from '@/stores/outage'
import { useRansomwareStore } from '@/stores/ransomware'

const MS_PER_MINUTE = 60_000
const MS_PER_HOUR = 60 * MS_PER_MINUTE
const MS_PER_DAY = 24 * MS_PER_HOUR

type GlobePointType =
  'earthquake' | 'ransomware' | 'scan' | 'iss' | 'outage' | 'hijack'

const LIFETIME_BY_TYPE: Record<GlobePointType, number> = {
  iss: 15 * MS_PER_MINUTE,
  scan: MS_PER_DAY,
  earthquake: MS_PER_DAY,
  hijack: MS_PER_DAY,
  ransomware: MS_PER_DAY,
  outage: 7 * MS_PER_DAY,
}

const COLOR_BY_TYPE: Record<GlobePointType, string> = {
  iss: '#4ade80',
  ransomware: '#facc15',
  outage: '#f59e0b',
  hijack: '#ef4444',
  scan: '#60a5fa',
  earthquake: '#a855f7',
}

const ALTITUDE_BY_TYPE: Record<GlobePointType, number> = {
  iss: 0.08,
  earthquake: 0.06,
  hijack: 0.075,
  outage: 0.06,
  ransomware: 0.045,
  scan: 0.03,
}

const RADIUS_BY_TYPE: Record<GlobePointType, number> = {
  iss: 0.6,
  earthquake: 0.55,
  hijack: 0.35,
  outage: 0.5,
  ransomware: 0.65,
  scan: 0.8,
}

export interface GlobePointDatum {
  id: string
  type: GlobePointType
  lat: number
  lng: number
  color: string
  altitude: number
  radius: number
}

export interface GlobeRingDatum {
  id: string
  lat: number
  lng: number
}

export function useGlobePoints(): GlobePointDatum[] {
  const quakes = useEarthquakeStore((s) => s.items)
  const victims = useRansomwareStore((s) => s.items)
  const outages = useOutageStore((s) => s.items)
  const hijacks = useBgpHijackStore((s) => s.items)
  const scan = useDShieldData()
  const iss = useIssPosition()
  const minute = Math.floor(useNow(MS_PER_MINUTE) / MS_PER_MINUTE)

  return useMemo(() => {
    const isCurrent = (type: GlobePointType, time: number): boolean =>
      minute * MS_PER_MINUTE - time < LIFETIME_BY_TYPE[type]

    const points = [
      ...quakes
        .filter((q) => isCurrent('earthquake', q.properties?.time ?? 0))
        .flatMap(quakePoint),
      ...countryPoints(
        'ransomware',
        victims
          .filter((v) => isCurrent('ransomware', timestamp(v.discovered)))
          .map((v) => v.country)
      ),
      ...countryPoints(
        'outage',
        outages
          .filter(
            (o) => !o.endDate && isCurrent('outage', timestamp(o.startDate))
          )
          .flatMap((o) => o.locations ?? [])
      ),
      ...countryPoints(
        'hijack',
        hijacks
          .filter((h) => isCurrent('hijack', timestamp(h.detectedAt)))
          .map(hijackCountry)
      ),
    ]
    if (scan.topips && isCurrent('scan', timestamp(scan.ts))) {
      points.push(
        ...countryPoints(
          'scan',
          scan.topips.map((s) => s.country)
        )
      )
    }
    if (iss && isCurrent('iss', iss.seenAt)) {
      points.push(point('iss', 'iss', iss.latitude, iss.longitude))
    }
    return points
  }, [quakes, victims, outages, hijacks, scan, iss, minute])
}

export function useGlobeRings(): GlobeRingDatum[] {
  const rings = useGlobeEvents((s) => s.rings)
  return useMemo(
    () =>
      rings.map((r) => ({
        id: r.id,
        lat: r.lat,
        lng: r.lng,
      })),
    [rings]
  )
}

function point(
  type: GlobePointType,
  id: string,
  lat: number,
  lng: number
): GlobePointDatum {
  return {
    id,
    type,
    lat,
    lng,
    color: COLOR_BY_TYPE[type],
    altitude: ALTITUDE_BY_TYPE[type],
    radius: RADIUS_BY_TYPE[type],
  }
}

function quakePoint(quake: EarthquakePayload): GlobePointDatum[] {
  const [lng, lat] = quake.geometry?.coordinates ?? []
  if (lat === undefined || lng === undefined) return []
  return [point('earthquake', `earthquake-${quake.id}`, lat, lng)]
}

function countryPoints(
  type: GlobePointType,
  countries: (string | undefined)[]
): GlobePointDatum[] {
  return [...new Set(countries)].flatMap((country) => {
    const centroid = country ? getCentroid(country) : null
    return centroid
      ? [point(type, `${type}-${country}`, centroid.lat, centroid.lng)]
      : []
  })
}
