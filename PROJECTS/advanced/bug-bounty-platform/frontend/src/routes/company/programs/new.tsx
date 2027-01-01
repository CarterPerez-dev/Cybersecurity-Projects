// ===================
// AngelaMos | 2026
// new.tsx
//
// Form for creating a program
//
// The slug follows the name until it is changed by hand, and it is fixed once
// the program exists. What is typed survives a reload. A response time that is
// no whole number of hours is not sent, and the field says what it takes. If the
// API refuses the program, useCreateProgram shows the reason and the text stays
// in the form.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   usePrograms.ts - useCreateProgram sends the program and clears the draft
//   program.form.store.ts - keeps the draft until it is sent, or until a logout
//   program.types.ts, field-error.tsx - read the response time, or say so
//   edit.tsx - opens next, for the scope and the rewards
//   routers.tsx - loads the page for signed-in users
// ===================

import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useCreateProgram } from '@/api/hooks'
import { ProgramVisibility, parseSlaHours } from '@/api/types'
import { PROGRAM_CONSTRAINTS, ROUTES, SLA_HINT } from '@/config'
import { FieldError } from '@/core/app/field-error'
import { useProgramFormStore } from '@/core/lib'
import styles from './new.module.scss'

function generateSlug(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .slice(0, PROGRAM_CONSTRAINTS.SLUG_MAX_LENGTH)
}

export function Component(): React.ReactElement {
  const navigate = useNavigate()
  const createProgram = useCreateProgram()
  const [hasTriedToSend, setHasTriedToSend] = useState(false)

  const {
    name,
    slug,
    description,
    rules,
    responseSlaHours,
    visibility,
    setName,
    setSlug,
    setDescription,
    setRules,
    setResponseSlaHours,
    setVisibility,
  } = useProgramFormStore()

  const handleNameChange = (value: string): void => {
    setName(value)
    if (!slug || slug === generateSlug(name)) {
      setSlug(generateSlug(value))
    }
  }

  const slaHours = parseSlaHours(responseSlaHours)
  const slaError = hasTriedToSend && slaHours === undefined ? SLA_HINT : undefined

  const handleSubmit = (e: React.FormEvent): void => {
    e.preventDefault()
    setHasTriedToSend(true)
    if (slaHours === undefined) return

    createProgram.mutate(
      {
        name,
        slug,
        description: description || undefined,
        rules: rules || undefined,
        response_sla_hours: slaHours,
        visibility,
      },
      {
        onSuccess: (program) =>
          navigate(ROUTES.COMPANY.EDIT_PROGRAM(program.slug)),
      }
    )
  }

  return (
    <div className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <Link to={ROUTES.COMPANY.PROGRAMS} className={styles.backLink}>
            Back to My Programs
          </Link>
          <h1 className={styles.title}>Create New Program</h1>
          <p className={styles.subtitle}>
            Set up your bug bounty program. You can add assets and rewards after
            creating.
          </p>
        </div>

        <form onSubmit={handleSubmit} className={styles.form}>
          <div className={styles.field}>
            <label htmlFor="name" className={styles.label}>
              Program Name
            </label>
            <input
              id="name"
              type="text"
              value={name}
              onChange={(e) => handleNameChange(e.target.value)}
              className={styles.input}
              placeholder="My Company Security"
              required
              maxLength={PROGRAM_CONSTRAINTS.NAME_MAX_LENGTH}
              autoComplete="off"
            />
          </div>

          <div className={styles.field}>
            <label htmlFor="slug" className={styles.label}>
              URL Slug
            </label>
            <div className={styles.slugWrapper}>
              <span className={styles.slugPrefix}>/programs/</span>
              <input
                id="slug"
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                className={styles.slugInput}
                placeholder="my-company"
                required
                maxLength={PROGRAM_CONSTRAINTS.SLUG_MAX_LENGTH}
                pattern="[a-z0-9\-]+"
              />
            </div>
            <span className={styles.hint}>
              Only lowercase letters, numbers, and hyphens
            </span>
          </div>

          <div className={styles.field}>
            <label htmlFor="description" className={styles.label}>
              Description
            </label>
            <textarea
              id="description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className={styles.textarea}
              placeholder="Brief description of your program..."
              rows={4}
              maxLength={PROGRAM_CONSTRAINTS.DESCRIPTION_MAX_LENGTH}
            />
          </div>

          <div className={styles.field}>
            <label htmlFor="rules" className={styles.label}>
              Program Rules
            </label>
            <textarea
              id="rules"
              value={rules}
              onChange={(e) => setRules(e.target.value)}
              className={styles.textarea}
              placeholder="Disclosure policy, testing guidelines, out of bounds activities..."
              rows={6}
              maxLength={PROGRAM_CONSTRAINTS.RULES_MAX_LENGTH}
            />
            <span className={styles.hint}>
              Define what researchers can and cannot do
            </span>
          </div>

          <div className={styles.row}>
            <div className={styles.field}>
              <label htmlFor="sla" className={styles.label}>
                Response SLA (hours)
              </label>
              <input
                id="sla"
                type="text"
                inputMode="numeric"
                value={responseSlaHours}
                onChange={(e) => setResponseSlaHours(e.target.value)}
                className={styles.input}
                placeholder={String(PROGRAM_CONSTRAINTS.SLA_HOURS_DEFAULT)}
                aria-invalid={slaError !== undefined}
                aria-describedby={slaError && 'sla-error'}
              />
              <span className={styles.hint}>Expected time to first response</span>
              <FieldError id="sla-error" message={slaError} />
            </div>

            <div className={styles.field}>
              <label htmlFor="visibility" className={styles.label}>
                Visibility
              </label>
              <select
                id="visibility"
                value={visibility}
                onChange={(e) =>
                  setVisibility(e.target.value as ProgramVisibility)
                }
                className={styles.select}
              >
                <option value={ProgramVisibility.PUBLIC}>
                  Public - Anyone can see and submit
                </option>
                <option value={ProgramVisibility.PRIVATE}>
                  Private - Not listed, open to anyone with the link
                </option>
                <option value={ProgramVisibility.INVITE_ONLY}>
                  Invite Only - Only you and admins can see it
                </option>
              </select>
            </div>
          </div>

          <div className={styles.actions}>
            <Link to={ROUTES.COMPANY.PROGRAMS} className={styles.cancelBtn}>
              Cancel
            </Link>
            <button
              type="submit"
              className={styles.submitBtn}
              disabled={createProgram.isPending || !name.trim() || !slug}
            >
              {createProgram.isPending ? 'Creating...' : 'Create Program'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

Component.displayName = 'NewProgram'
