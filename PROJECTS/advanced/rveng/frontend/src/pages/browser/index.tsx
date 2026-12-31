// ===================
// © AngelaMos | 2026
// index.tsx
//
// First page, with all challenges and how many of them are solved
//
// If the progress cannot be loaded, the bar and the badges are missing without
// a message. The challenges are still there.
//
// Key components:
//   Component - the page, under the name that React Router looks for
//
// Connects to:
//   routers.tsx - loads it for / and for every unknown path
//   index.ts (hooks) - useChallenges() and useProgress() load what it shows
//   ChallengeCard.tsx, ProgressBar.tsx - one challenge, and the bar
// ===================

import { useChallenges, useProgress } from '@/api/hooks'
import { ChallengeCard, ProgressBar } from '@/components'
import styles from './browser.module.scss'

export function Component(): React.ReactElement {
  const challenges = useChallenges()
  const progress = useProgress()
  const solvedSet = new Set(progress.data?.solved ?? [])

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <h1 className={styles.title}>Challenges</h1>
        <p className={styles.subtitle}>
          Read the binary. Reach the answer. Reveal the source.
        </p>
      </header>

      {progress.data && (
        <div className={styles.progress}>
          <ProgressBar
            solved={progress.data.solved.length}
            total={progress.data.total}
          />
        </div>
      )}

      {challenges.isLoading && <p className={styles.state}>Loading...</p>}
      {challenges.isError && (
        <p className={styles.state}>Failed to load challenges</p>
      )}

      {challenges.data && (
        <div className={styles.grid}>
          {challenges.data.map((challenge) => (
            <ChallengeCard
              key={challenge.id}
              challenge={challenge}
              solved={solvedSet.has(challenge.id)}
            />
          ))}
        </div>
      )}
    </div>
  )
}

Component.displayName = 'Browser'
