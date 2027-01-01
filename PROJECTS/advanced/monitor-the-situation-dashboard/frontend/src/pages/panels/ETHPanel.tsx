// ===================
// ©AngelaMos | 2026
// ETHPanel.tsx
//
// Panel with the live price of Ether and its change over the last hour
//
// Prices can arrive several times a second, so the number changes at most every
// 1.5 seconds. It flashes green when it rises and red when it falls. After a
// minute without a price the dot turns gray.
//
// Connects to:
//   useCoinbasePrices.ts - last tick of ETH-USD, with the change over an hour
//   useThrottledValue.ts, usePriceFlash.ts - slow the number down and color it
//   freshness.ts - has the limit for the dot
//   Panel.tsx - frame around the price
//   Dashboard.tsx - renders the panel unless Coinbase is turned off
// ===================

import { useCoinbasePrices } from '@/api/hooks'
import { usePriceFlash } from '@/lib/usePriceFlash'
import { useThrottledValue } from '@/lib/useThrottledValue'
import { STALE_AFTER_MS } from '@/stores/freshness'
import styles from './ETHPanel.module.scss'
import { Panel } from './Panel'

const SYMBOL = 'ETH-USD'
const PERCENT_DECIMALS = 2
const PRICE_DECIMALS = 2
const PRICE_THROTTLE_MS = 1_500

export function ETHPanel(): React.ReactElement {
  const latest = useCoinbasePrices(SYMBOL)

  const rawPriceNum = latest ? Number(latest.price) : null
  const priceNum = useThrottledValue(rawPriceNum, PRICE_THROTTLE_MS)
  const { dir: flashDir, key: flashKey } = usePriceFlash(priceNum)

  const priceClass = [
    styles.price,
    flashDir === 'up'
      ? styles.flashUp
      : flashDir === 'down'
        ? styles.flashDown
        : '',
  ]
    .filter(Boolean)
    .join(' ')

  return (
    <Panel
      title="ETH"
      subtitle="USD"
      source="coinbase"
      accent="eth"
      rawHref="https://www.coinbase.com/price/ethereum"
      rawLabel="Coinbase ETH"
      lastTickAt={latest?.seenAt}
      staleAfterMs={STALE_AFTER_MS.eth}
    >
      <div className={styles.hero}>
        <span key={flashKey} className={priceClass}>
          {fmtPrice(priceNum)}
        </span>
        <span className={styles.unit}>USD</span>
      </div>
      <div className={styles.changes}>
        <ChangeRow label="1H" pct={latest?.change_pct_1h ?? null} />
      </div>
    </Panel>
  )
}

ETHPanel.displayName = 'ETHPanel'

function ChangeRow({
  label,
  pct,
}: {
  label: string
  pct: number | null
}): React.ReactElement {
  const isUp = pct !== null && pct >= 0
  return (
    <div className={styles.change}>
      <span className={styles.changeLabel}>{label}</span>
      <span className={styles.changeValue}>
        {pct === null ? (
          '—'
        ) : (
          <>
            <span className={isUp ? styles.up : styles.down}>
              {isUp ? '△' : '▽'}
            </span>
            {` ${Math.abs(pct).toFixed(PERCENT_DECIMALS)} %`}
          </>
        )}
      </span>
    </div>
  )
}

function fmtPrice(n: number | null): string {
  if (n === null || !Number.isFinite(n)) return '—'
  return n.toLocaleString(undefined, {
    minimumFractionDigits: PRICE_DECIMALS,
    maximumFractionDigits: PRICE_DECIMALS,
  })
}
