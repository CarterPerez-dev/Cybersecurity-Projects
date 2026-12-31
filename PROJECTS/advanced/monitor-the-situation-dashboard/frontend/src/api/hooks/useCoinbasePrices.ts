// ===================
// ©AngelaMos | 2026
// useCoinbasePrices.ts
//
// Hook that returns the price of a symbol such as BTC-USD
//
// The first price comes from the snapshot, the next ones from the WebSocket.
// Both go into the same store. A tick also has the change over the last hour,
// once the backend knows it.
//
// Connects to:
//   snapshot.ts - useSnapshot() has the last tick of every symbol
//   prices.ts - the store, which keeps one tick per symbol
//   coinbase.types.ts - checks the ticks of the snapshot
//   BTCPanel.tsx, ETHPanel.tsx - show the price
// ===================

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
