// ©AngelaMos | 2026
// useCoinbasePrices.ts

import { useEffect } from 'react'
import { useSnapshot } from '@/api/snapshot'
import { type CoinbaseTick, isValidCoinbasePriceMap } from '@/api/types'
import { usePrices } from '@/stores/prices'

export function useCoinbasePrices(symbol: string): CoinbaseTick | undefined {
  const { data } = useSnapshot()
  const push = usePrices((s) => s.push)

  const priceMap = data?.coinbase_price
  const seed = isValidCoinbasePriceMap(priceMap) ? priceMap[symbol] : undefined
  useEffect(() => {
    if (seed) push(seed)
  }, [seed, push])

  return usePrices((s) => s.latest[symbol])
}
