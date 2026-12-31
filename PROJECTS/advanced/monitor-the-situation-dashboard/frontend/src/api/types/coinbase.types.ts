// ===================
// ©AngelaMos | 2026
// coinbase.types.ts
//
// Schemas and types for the prices from Coinbase
//
// The WebSocket sends one tick at a time, the snapshot has a map with the last
// tick of every symbol. A tick has no change_pct_1h until the backend has
// collected the prices of about an hour.
//
// Key exports:
//   CoinbaseTick, CoinbasePriceMap - A single tick, and the map
//   isValidCoinbaseTick, isValidCoinbasePriceMap - Check one and the other
//
// Connects to:
//   lifecycle.ts - checks the ticks that arrive
//   useCoinbasePrices.ts - checks the map of the snapshot
//   prices.ts - keeps the ticks
// ===================

import { z } from 'zod'

export const coinbaseTickSchema = z.object({
  symbol: z.string(),
  ts: z.string(),
  price: z.string(),
  volume_24h: z.string().optional(),
  change_pct_1h: z.number().optional(),
})

export type CoinbaseTick = z.infer<typeof coinbaseTickSchema>

export const coinbasePriceMapSchema = z.record(z.string(), coinbaseTickSchema)

export type CoinbasePriceMap = z.infer<typeof coinbasePriceMapSchema>

export const isValidCoinbaseTick = (data: unknown): data is CoinbaseTick => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  return coinbaseTickSchema.safeParse(data).success
}

export const isValidCoinbasePriceMap = (
  data: unknown
): data is CoinbasePriceMap => {
  if (data === null || data === undefined || typeof data !== 'object')
    return false
  if (Array.isArray(data)) return false
  return coinbasePriceMapSchema.safeParse(data).success
}
