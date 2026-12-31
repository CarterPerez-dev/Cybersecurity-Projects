// ===================
// © AngelaMos | 2026
// ChallengeCard.tsx
//
// Card for one challenge in the list, and the link to its page
//
// Shows the module, the title, and the id, and a badge if the challenge is
// solved.
//
// Key components:
//   ChallengeCard - takes challenge and solved
//
// Connects to:
//   index.tsx (browser) - shows a card for each challenge
//   config.ts - ROUTES.challenge() has the address of the page
// ===================

import { Link } from 'react-router-dom'
import type { ChallengeSummary } from '@/api/types'
import { ROUTES } from '@/config'
import styles from './ChallengeCard.module.scss'

interface ChallengeCardProps {
  challenge: ChallengeSummary
  solved: boolean
}

export function ChallengeCard({
  challenge,
  solved,
}: ChallengeCardProps): React.ReactElement {
  return (
    <Link to={ROUTES.challenge(challenge.id)} className={styles.card}>
      <div className={styles.top}>
        <span className={styles.module}>{challenge.module}</span>
        {solved && <span className={styles.solved}>Solved</span>}
      </div>
      <h3 className={styles.title}>{challenge.title}</h3>
      <span className={styles.id}>{challenge.id}</span>
    </Link>
  )
}
