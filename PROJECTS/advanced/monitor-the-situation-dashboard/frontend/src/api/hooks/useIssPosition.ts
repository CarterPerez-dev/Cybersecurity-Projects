// ©AngelaMos | 2026
// useIssPosition.ts

import { useLatest } from '@/api/snapshot'
import { type IssPosition, isValidIssPosition } from '@/api/types'

export function useIssPosition(): IssPosition | undefined {
  const raw = useLatest('iss_position')
  return isValidIssPosition(raw) ? raw : undefined
}
