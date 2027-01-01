// ===================
// © AngelaMos | 2026
// report-form.tsx
//
// Fields of a vulnerability report, for a new one and for an edit
//
// The text is not kept here. The page passes what is in the store and gets each
// change back, so that nothing is lost if the page goes away. An edit can also have
// texts that were overtaken by a newer version of the report. They wait below their
// fields until somebody chooses. What the page has to say before the form is sent is
// passed as children, and gets its place above the buttons.
//
// Key components:
//   ReportForm - the fields with the buttons to send and to cancel
//
// Connects to:
//   report.form.store.ts - ReportDraft, what is typed
//   config.ts - REPORT_CONSTRAINTS, the limits of the text fields
//   overtaken.tsx - shows a text that was overtaken
//   submit.tsx, reports/[id]/index.tsx - send the draft
// ===================

import { useId } from 'react'
import { SEVERITY_LABELS, type Severity } from '@/api/types'
import { REPORT_CONSTRAINTS } from '@/config'
import type { ReportDraft } from '@/core/lib'
import { OvertakenFields, OvertakenText } from './overtaken'
import styles from './report-form.module.scss'

type TextName = Exclude<keyof ReportDraft, 'severity'>

interface ReportFormProps {
  draft: ReportDraft
  overtaken?: Partial<ReportDraft>
  isPending: boolean
  submitLabel: string
  pendingLabel: string
  onChange: (changes: Partial<ReportDraft>) => void
  onSubmit: () => void
  onCancel: () => void
  children?: React.ReactNode
}

const SEVERITY_LABEL = 'Severity Assessment'

export function ReportForm({
  draft,
  overtaken = {},
  isPending,
  submitLabel,
  pendingLabel,
  onChange,
  onSubmit,
  onCancel,
  children,
}: ReportFormProps): React.ReactElement {
  const id = useId()

  const getTextProps = (
    name: TextName
  ): React.ComponentProps<'input'> & React.ComponentProps<'textarea'> => ({
    id: `${id}${name}`,
    value: draft[name],
    readOnly: overtaken[name] !== undefined,
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      onChange({ [name]: e.target.value }),
  })

  const renderOvertaken = (name: TextName): React.ReactNode => {
    const text = overtaken[name]
    return (
      text !== undefined && (
        <OvertakenText
          fieldId={`${id}${name}`}
          text={text}
          onUse={() => onChange({ [name]: text })}
          onDiscard={() => onChange({ [name]: draft[name] })}
        />
      )
    )
  }

  const handleSubmit = (e: React.FormEvent): void => {
    e.preventDefault()
    onSubmit()
  }

  return (
    <form onSubmit={handleSubmit} className={styles.form}>
      <div className={styles.field}>
        <label htmlFor={`${id}title`} className={styles.label}>
          Title
        </label>
        <input
          {...getTextProps('title')}
          type="text"
          className={styles.input}
          placeholder="Brief, descriptive title"
          required
          maxLength={REPORT_CONSTRAINTS.TITLE_MAX_LENGTH}
        />
        {renderOvertaken('title')}
      </div>

      <div className={styles.field}>
        <label htmlFor={`${id}severity`} className={styles.label}>
          {SEVERITY_LABEL}
        </label>
        <select
          id={`${id}severity`}
          value={draft.severity}
          onChange={(e) => onChange({ severity: e.target.value as Severity })}
          className={styles.select}
        >
          {Object.entries(SEVERITY_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <span className={styles.hint}>
          Your initial assessment. The program may adjust this after review.
        </span>
        <OvertakenFields labels={overtaken.severity ? [SEVERITY_LABEL] : []} />
      </div>

      <div className={styles.field}>
        <label htmlFor={`${id}description`} className={styles.label}>
          Description
        </label>
        <textarea
          {...getTextProps('description')}
          className={styles.textarea}
          placeholder="Detailed description of the vulnerability..."
          required
          rows={6}
          maxLength={REPORT_CONSTRAINTS.DESCRIPTION_MAX_LENGTH}
        />
        {renderOvertaken('description')}
      </div>

      <div className={styles.field}>
        <label htmlFor={`${id}stepsToReproduce`} className={styles.label}>
          Steps to Reproduce
        </label>
        <textarea
          {...getTextProps('stepsToReproduce')}
          className={styles.textarea}
          placeholder="1. Go to...&#10;2. Click on...&#10;3. Observe that..."
          rows={6}
          maxLength={REPORT_CONSTRAINTS.STEPS_MAX_LENGTH}
        />
        <span className={styles.hint}>
          Clear, numbered steps to reproduce the issue
        </span>
        {renderOvertaken('stepsToReproduce')}
      </div>

      <div className={styles.field}>
        <label htmlFor={`${id}impact`} className={styles.label}>
          Impact
        </label>
        <textarea
          {...getTextProps('impact')}
          className={styles.textarea}
          placeholder="What is the security impact? What can an attacker do?"
          rows={4}
          maxLength={REPORT_CONSTRAINTS.IMPACT_MAX_LENGTH}
        />
        <span className={styles.hint}>
          Explain the potential damage or risk this vulnerability poses
        </span>
        {renderOvertaken('impact')}
      </div>

      {children}

      <div className={styles.actions}>
        <button type="button" onClick={onCancel} className={styles.cancelButton}>
          Cancel
        </button>
        <button
          type="submit"
          className={styles.submitButton}
          disabled={isPending || !draft.title.trim() || !draft.description.trim()}
        >
          {isPending ? pendingLabel : submitLabel}
        </button>
      </div>
    </form>
  )
}
