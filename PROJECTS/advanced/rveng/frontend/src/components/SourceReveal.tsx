// ===================
// © AngelaMos | 2026
// SourceReveal.tsx
//
// Box with the C source of a challenge, shown after a right answer
//
// It gets the whole source.c of the challenge, so every comment in that file
// can be read on the page too.
//
// Key components:
//   SourceReveal - takes source
//
// Connects to:
//   AnswerRunner.tsx - shows it when the API has sent the source
//   store.py - load_challenge() reads source.c
// ===================

import styles from './SourceReveal.module.scss'

export function SourceReveal({ source }: { source: string }): React.ReactElement {
  return (
    <div className={styles.reveal}>
      <h3 className={styles.heading}>Source revealed</h3>
      <p className={styles.note}>
        You reached the answer from the binary. Here is the C that produced it.
      </p>
      <pre className={styles.code}>{source}</pre>
    </div>
  )
}
