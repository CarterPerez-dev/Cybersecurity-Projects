// ===================
// ©AngelaMos | 2026
// globeCamera.ts
//
// Moves the camera of the globe to a place
//
// By default that takes 1.2 seconds, and the camera ends up a little closer than
// in the view at the start.
//
// Key exports:
//   panTo - Takes the reference to the globe, a latitude and a longitude
//   GlobeRef - Type of that reference
//
// Connects to:
//   Globe.tsx - calls panTo() for the place in focusEvent
// ===================

import type { MutableRefObject } from 'react'
import type { GlobeMethods } from 'react-globe.gl'

const DEFAULT_PAN_DURATION_MS = 1200
const DEFAULT_FOCUS_ALTITUDE = 1.8

export type GlobeRef = MutableRefObject<GlobeMethods | undefined>

export function panTo(
  ref: GlobeRef,
  lat: number,
  lng: number,
  durationMs: number = DEFAULT_PAN_DURATION_MS,
  altitude: number = DEFAULT_FOCUS_ALTITUDE
): void {
  ref.current?.pointOfView({ lat, lng, altitude }, durationMs)
}
