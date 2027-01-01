// ===================
// © AngelaMos | 2026
// AnswerRunner.tsx
//
// Form for an answer, with the verdict and the revealed source below it
//
// The source is only there until somebody submits a wrong answer or leaves the
// page. After that, the right answer has to be submitted again to see it. If a
// submission fails, the form says nothing, and query.config.ts shows a toast.
//
// Key components:
//   AnswerRunner - takes cid, category for the hint, and solved
//
// Connects to:
//   Workspace.tsx - shows it below the mission
//   index.ts (hooks) - useSubmit() sends the answer
//   config.ts - CATEGORY_HINT has a hint for each category
//   SourceReveal.tsx - shows the source
// ===================

import { type FormEvent, useState } from 'react'
import { useSubmit } from '@/api/hooks'
import type { SubmitResult } from '@/api/types'
import { CATEGORY_HINT, type Category } from '@/config'
import styles from './AnswerRunner.module.scss'
import { SourceReveal } from './SourceReveal'

interface AnswerRunnerProps {
  cid: string
  category: Category
  solved: boolean
}

export function AnswerRunner({
  cid,
  category,
  solved,
}: AnswerRunnerProps): React.ReactElement {
  const [answer, setAnswer] = useState('')
  const [result, setResult] = useState<SubmitResult | null>(null)
  const submit = useSubmit(cid)

  const onSubmit = (event: FormEvent): void => {
    event.preventDefault()
    if (answer.trim().length === 0) {
      return
    }
    submit.mutate(answer, { onSuccess: (data) => setResult(data) })
  }

  const pending = submit.isPending
  const empty = answer.trim().length === 0

  return (
    <form className={styles.runner} onSubmit={onSubmit}>
      <label className={styles.field}>
        <span className={styles.hint}>{CATEGORY_HINT[category]}</span>
        <div className={styles.inputRow}>
          <input
            className={styles.input}
            value={answer}
            onChange={(e) => setAnswer(e.target.value)}
            placeholder="Your answer"
            spellCheck={false}
            autoComplete="off"
          />
          <button type="submit" disabled={pending || empty}>
            {pending ? 'Checking...' : 'Submit'}
          </button>
        </div>
      </label>

      {result && (
        <div className={result.correct ? styles.correct : styles.incorrect}>
          {result.message}
        </div>
      )}

      {result?.correct && result.revealed_source && (
        <SourceReveal source={result.revealed_source} />
      )}

      {solved && result === null && (
        <p className={styles.solvedNote}>
          Already solved. Submit again to reveal the source.
        </p>
      )}
    </form>
  )
}
