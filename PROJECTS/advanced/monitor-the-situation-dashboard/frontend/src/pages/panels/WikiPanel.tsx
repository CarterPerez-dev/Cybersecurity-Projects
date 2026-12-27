// ©AngelaMos | 2026
// WikiPanel.tsx

import { useCollectorStatus, useNewsData } from '@/api/hooks'
import { articleUrl } from '@/api/types'
import { Panel } from './Panel'
import styles from './WikiPanel.module.scss'

const MAX_ITEMS = 6
const MS_PER_SECOND = 1_000
const SECONDS_PER_MINUTE = 60
const SECONDS_PER_HOUR = 3_600

export function WikiPanel(): React.ReactElement {
  const { items } = useNewsData()
  const { isStale, lastTickAt } = useCollectorStatus('wikipedia')
  const recent = items.slice(0, MAX_ITEMS)

  return (
    <Panel
      title="News"
      subtitle="Wikipedia ITN"
      source="en.wikipedia.org"
      accent="wiki"
      rawHref="https://en.wikipedia.org/wiki/Template:In_the_news"
      isStale={isStale}
      lastTickAt={lastTickAt}
      batch
    >
      <div className={styles.list}>
        {recent.length === 0 ? (
          <div className={styles.empty}>—</div>
        ) : (
          recent.map((item) => (
            <div key={item.id} className={styles.row}>
              <a
                className={styles.headline}
                href={articleUrl(item)}
                target="_blank"
                rel="noreferrer noopener"
              >
                {item.text}
              </a>
              <span className={styles.ts}>{fmtRel(item.occurred_at)}</span>
            </div>
          ))
        )}
      </div>
    </Panel>
  )
}

WikiPanel.displayName = 'WikiPanel'

function fmtRel(iso: string): string {
  const diff = (Date.now() - Date.parse(iso)) / MS_PER_SECOND
  if (diff < SECONDS_PER_MINUTE) return `${Math.max(Math.floor(diff), 0)}s`
  if (diff < SECONDS_PER_HOUR) return `${Math.floor(diff / SECONDS_PER_MINUTE)}m`
  return `${Math.floor(diff / SECONDS_PER_HOUR)}h`
}
