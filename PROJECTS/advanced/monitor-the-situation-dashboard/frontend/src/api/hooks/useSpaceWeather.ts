// ©AngelaMos | 2026
// useSpaceWeather.ts

import { useLatest } from '@/api/snapshot'
import { isValidSpaceWeatherData, type SpaceWeatherData } from '@/api/types'

export function useSpaceWeather(): SpaceWeatherData {
  const raw = useLatest('space_weather')
  return isValidSpaceWeatherData(raw) ? raw : {}
}
