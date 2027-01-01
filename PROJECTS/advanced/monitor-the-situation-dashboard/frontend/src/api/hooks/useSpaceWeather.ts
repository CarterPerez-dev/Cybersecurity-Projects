// ===================
// ©AngelaMos | 2026
// useSpaceWeather.ts
//
// Hook that returns the last readings of the space weather, or an empty object
//
// Connects to:
//   snapshot.ts - useLatest() returns the last event of the topic
//   intel.types.ts - isValidSpaceWeatherData() checks the format
//   SpaceWeatherPanel.tsx - shows the readings
// ===================

import { useLatest } from '@/api/snapshot'
import { isValidSpaceWeatherData, type SpaceWeatherData } from '@/api/types'

export function useSpaceWeather(): SpaceWeatherData {
  const raw = useLatest('space_weather')
  return isValidSpaceWeatherData(raw) ? raw : {}
}
