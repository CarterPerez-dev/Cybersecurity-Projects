// ===================
// ©AngelaMos | 2026
// useCoinbasePrices.ts
//
// Hook that returns the price of a symbol such as BTC-USD
//
// The first price comes from the snapshot, the next ones from the WebSocket.
// Both go into the same store, which keeps the newest and knows how fresh it is.
// A tick also has the change over the last hour, once the backend knows it.
//
// Connects to:
//   snapshot.ts - useSnapshot() has the last tick of every symbol
//   prices.ts - the store, which keeps one tick per symbol
//   coinbase.types.ts - checks the ticks of the snapshot
//   BTCPanel.tsx, ETHPanel.tsx - show the price
//   StatusFooter.tsx - shows how old it is
// ===================

import { useEffect } from 'react'
import { useSnapshot } from '@/api/snapshot'
import { type CoinbaseTick, isValidCoinbasePriceMap } from '@/api/types'
import type { Seen } from '@/stores/latest'
import { usePrices } from '@/stores/prices'

export function useCoinbasePrices(
  symbol: string
): Seen<CoinbaseTick> | undefined {
  const { data } = useSnapshot()
  const load = usePrices((s) => s.load)

  const priceMap = data?.coinbase_price
  const stored = isValidCoinbasePriceMap(priceMap) ? priceMap[symbol] : undefined
  useEffect(() => {
    if (stored) load(stored)
  }, [stored, load])

  return usePrices((s) => s.latest[symbol])
}
