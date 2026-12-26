// ©AngelaMos | 2026
// attack-map.tsx

import type { LatLngBoundsLiteral } from 'leaflet'
import { CircleMarker, ImageOverlay, MapContainer, Tooltip } from 'react-leaflet'
import 'leaflet/dist/leaflet.css'
import type { Attacker } from '@/api/types'
import styles from './attack-map.module.scss'
import world from './world.svg'

const MIN_RADIUS = 4
const MAX_RADIUS = 18
const MERCATOR_MAX_LATITUDE = 85.0511
const WORLD: LatLngBoundsLiteral = [
  [-MERCATOR_MAX_LATITUDE, -180],
  [MERCATOR_MAX_LATITUDE, 180],
]
const INHABITED: LatLngBoundsLiteral = [
  [-56, -180],
  [75, 180],
]

interface AttackMapProps {
  attackers: Attacker[]
}

export function AttackMap({ attackers }: AttackMapProps) {
  const maxEvents = Math.max(...attackers.map((a) => a.total_events), 1)

  return (
    <div className={styles.wrapper}>
      <MapContainer
        bounds={INHABITED}
        maxBounds={WORLD}
        zoomSnap={0}
        className={styles.map}
        scrollWheelZoom={false}
        zoomControl={false}
      >
        <ImageOverlay
          url={world}
          bounds={WORLD}
          attribution="Natural Earth"
          alt="World map"
        />

        {attackers.map((attacker) => {
          if (!attacker.geo.latitude && !attacker.geo.longitude) return null

          const ratio = attacker.total_events / maxEvents
          const radius = MIN_RADIUS + ratio * (MAX_RADIUS - MIN_RADIUS)

          return (
            <CircleMarker
              key={attacker.id}
              center={[attacker.geo.latitude, attacker.geo.longitude]}
              radius={radius}
              pathOptions={{
                color: 'oklch(0.6 0.22 25)',
                fillColor: 'oklch(0.6 0.22 25)',
                fillOpacity: 0.6,
                weight: 1,
              }}
            >
              <Tooltip>
                <strong>{attacker.ip}</strong>
                <br />
                {attacker.geo.country}{' '}
                {attacker.geo.city ? `- ${attacker.geo.city}` : ''}
                <br />
                Events: {attacker.total_events}
              </Tooltip>
            </CircleMarker>
          )
        })}
      </MapContainer>
    </div>
  )
}
