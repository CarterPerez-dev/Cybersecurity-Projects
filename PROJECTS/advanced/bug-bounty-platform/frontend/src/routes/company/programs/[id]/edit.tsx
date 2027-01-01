// ===================
// AngelaMos | 2026
// edit.tsx
//
// Page for editing a program: its details, its scope and its rewards
//
// Each section saves on its own and sends only what somebody has changed. A field
// that somebody else has changed in the meantime shows the newer value and is left
// alone, so a status that an admin has set stays. The texts and the form for a new
// asset are in the store and survive a session that ends. The short fields are not.
// Saving the rewards replaces all tiers on the server. A blank minimum is sent as 0,
// and one amount that cannot be read keeps the whole list from being sent. The
// address has the slug of the program, although the folder is called [id].
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//   ProgramDetails, AssetsSection, RewardsSection - what can be changed
//   DeleteSection - deletes the program with all reports to it
//
// Connects to:
//   usePrograms.ts - loads the program and sends the changes
//   program.form.store.ts - keeps the texts and the new asset
//   edits.ts, changed.fields.ts - what the forms show, and what is sent
//   money.ts - reads the rewards, and writes them into the fields
//   program.types.ts - types, values and labels, and parseSlaHours
//   field-error.tsx, overtaken.tsx - a wrong field, and one that others changed
//   errors.ts, notice.tsx - whether an asset can be added already, and what then
//   load-error.tsx - says what is wrong with a program
//   routers.tsx - loads the page for signed-in users
// ===================

import { useId, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  useAddAsset,
  useDeleteAsset,
  useDeleteProgram,
  useProgram,
  useSetRewardTiers,
  useUpdateProgram,
} from '@/api/hooks'
import {
  ASSET_TYPE_LABELS,
  type Asset,
  type AssetType,
  type Program,
  type ProgramDetail,
  type ProgramStatus,
  type ProgramUpdate,
  type ProgramVisibility,
  parseSlaHours,
  type RewardTierCreate,
  SEVERITY_LABELS,
  Severity,
  STATUS_LABELS,
  VISIBILITY_LABELS,
} from '@/api/types'
import {
  ASSET_CONSTRAINTS,
  PROGRAM_CONSTRAINTS,
  ROUTES,
  SLA_HINT,
} from '@/config'
import { mayBeStored } from '@/core/api'
import { FieldError } from '@/core/app/field-error'
import { LoadError } from '@/core/app/load-error'
import { Notice } from '@/core/app/notice'
import { OvertakenFields, OvertakenText } from '@/core/app/overtaken'
import {
  type AssetDraft,
  changedFields,
  type Edits,
  EMPTY_ASSET,
  fieldsOf,
  MONEY_HINT,
  moneyText,
  type ProgramTexts,
  parseMoney,
  useEdits,
  useProgramFormStore,
} from '@/core/lib'
import styles from './edit.module.scss'

interface ProgramChoices {
  status: ProgramStatus
  visibility: ProgramVisibility
  responseSlaHours: string
}

type ProgramFields = ProgramTexts & ProgramChoices

const LABELS: Record<keyof ProgramFields, string> = {
  name: 'Name',
  status: 'Status',
  visibility: 'Visibility',
  responseSlaHours: 'Response SLA (hours)',
  description: 'Description',
  rules: 'Rules',
}

function toTexts(program: Program): ProgramTexts {
  return {
    name: program.name,
    description: program.description ?? '',
    rules: program.rules ?? '',
  }
}

function toChoices(program: Program): ProgramChoices {
  return {
    status: program.status,
    visibility: program.visibility,
    responseSlaHours: String(program.response_sla_hours),
  }
}

function toUpdate(fields: ProgramFields): ProgramUpdate {
  return {
    name: fields.name.trim(),
    description: fields.description.trim() || null,
    rules: fields.rules.trim() || null,
    response_sla_hours: parseSlaHours(fields.responseSlaHours),
    status: fields.status,
    visibility: fields.visibility,
  }
}

interface TextFieldProps {
  label: string
  value: string
  overtakenText: string | undefined
  maxLength: number
  rows?: number
  onChange: (text: string) => void
}

function TextField({
  label,
  value,
  overtakenText,
  maxLength,
  rows,
  onChange,
}: TextFieldProps): React.ReactElement {
  const id = useId()
  const isOvertaken = overtakenText !== undefined
  const field = {
    id,
    value,
    maxLength,
    readOnly: isOvertaken,
    onChange: (
      e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>
    ): void => onChange(e.target.value),
  }

  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        {label}
      </label>
      {rows === undefined ? (
        <input {...field} type="text" className={styles.input} />
      ) : (
        <textarea {...field} rows={rows} className={styles.textarea} />
      )}
      {isOvertaken && (
        <OvertakenText
          fieldId={id}
          text={overtakenText}
          onUse={() => onChange(overtakenText)}
          onDiscard={() => onChange(value)}
        />
      )}
    </div>
  )
}

interface ProgramFormProps {
  program: ProgramDetail
  loadedAt: number
}

function ProgramDetails({
  program,
  loadedAt,
}: ProgramFormProps): React.ReactElement {
  const id = useId()
  const updateProgram = useUpdateProgram()
  const { edits, changeEdits } = useProgramFormStore()
  const [chosen, setChosen] = useState<Edits<ProgramChoices>>({})
  const [hasTriedToSave, setHasTriedToSave] = useState(false)

  const savedTexts = toTexts(program)
  const savedChoices = toChoices(program)
  const texts = useEdits({
    saved: savedTexts,
    loadedAt,
    edits: edits[program.id] ?? {},
    changeEdits: (change) => changeEdits(program.id, change),
  })
  const choices = useEdits({
    saved: savedChoices,
    loadedAt,
    edits: chosen,
    changeEdits: setChosen,
  })

  const values = { ...texts.values, ...choices.values }
  const unsaved = fieldsOf(LABELS).filter((field) =>
    [...texts.unsaved, ...choices.unsaved].includes(field)
  )
  const isTimeWrong = parseSlaHours(values.responseSlaHours) === undefined
  const slaError = hasTriedToSave && isTimeWrong ? SLA_HINT : undefined

  const handleSave = async (): Promise<void> => {
    setHasTriedToSave(true)
    if (isTimeWrong) return

    const data = changedFields(
      toUpdate(values),
      toUpdate({ ...savedTexts, ...savedChoices })
    )
    const stored = { ...program, ...data }
    const answer = updateProgram.mutateAsync({ id: program.id, data })
    const [isSaved] = await Promise.all([
      texts.send(toTexts(stored), answer),
      choices.send(toChoices(stored), answer, fieldsOf(choices.overtaken)),
    ])
    if (isSaved) setHasTriedToSave(false)
  }

  const handleDiscard = (): void => {
    if (!confirm('Discard your changes to this program?')) return

    changeEdits(program.id, () => ({}))
    setChosen({})
    setHasTriedToSave(false)
  }

  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <h2 className={styles.sectionTitle}>Program Details</h2>
        {unsaved.length > 0 && (
          <span className={styles.unsaved}>
            Unsaved changes: {unsaved.map((field) => LABELS[field]).join(', ')}
          </span>
        )}
      </div>
      <div className={styles.fields}>
        <TextField
          label={LABELS.name}
          value={values.name}
          overtakenText={texts.overtaken.name}
          maxLength={PROGRAM_CONSTRAINTS.NAME_MAX_LENGTH}
          onChange={(name) => texts.edit({ name })}
        />
        <div className={styles.row}>
          <label className={styles.field}>
            <span className={styles.label}>{LABELS.status}</span>
            <select
              value={values.status}
              onChange={(e) =>
                choices.edit({ status: e.target.value as ProgramStatus })
              }
              className={styles.select}
            >
              {Object.entries(STATUS_LABELS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className={styles.field}>
            <span className={styles.label}>{LABELS.visibility}</span>
            <select
              value={values.visibility}
              onChange={(e) =>
                choices.edit({ visibility: e.target.value as ProgramVisibility })
              }
              className={styles.select}
            >
              {Object.entries(VISIBILITY_LABELS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <div className={styles.field}>
            <label htmlFor={`${id}sla`} className={styles.label}>
              {LABELS.responseSlaHours}
            </label>
            <input
              id={`${id}sla`}
              type="text"
              inputMode="numeric"
              value={values.responseSlaHours}
              onChange={(e) => choices.edit({ responseSlaHours: e.target.value })}
              className={styles.input}
              aria-invalid={slaError !== undefined}
              aria-describedby={slaError && `${id}sla-error`}
            />
            <FieldError id={`${id}sla-error`} message={slaError} />
          </div>
        </div>
        <TextField
          label={LABELS.description}
          value={values.description}
          overtakenText={texts.overtaken.description}
          maxLength={PROGRAM_CONSTRAINTS.DESCRIPTION_MAX_LENGTH}
          rows={3}
          onChange={(description) => texts.edit({ description })}
        />
        <TextField
          label={LABELS.rules}
          value={values.rules}
          overtakenText={texts.overtaken.rules}
          maxLength={PROGRAM_CONSTRAINTS.RULES_MAX_LENGTH}
          rows={5}
          onChange={(rules) => texts.edit({ rules })}
        />
        <OvertakenFields
          labels={fieldsOf(choices.overtaken).map((field) => LABELS[field])}
        />
        <div className={styles.actions}>
          <button
            type="button"
            onClick={handleSave}
            className={styles.saveBtn}
            disabled={updateProgram.isPending || !values.name.trim()}
          >
            {updateProgram.isPending ? 'Saving...' : 'Save Changes'}
          </button>
          {unsaved.length > 0 && (
            <button
              type="button"
              onClick={handleDiscard}
              className={styles.discardBtn}
              disabled={updateProgram.isPending}
            >
              Discard Changes
            </button>
          )}
        </div>
      </div>
    </div>
  )
}

function AssetsSection({
  program,
}: {
  program: ProgramDetail
}): React.ReactElement {
  const addAsset = useAddAsset()
  const deleteAsset = useDeleteAsset()
  const { assets, setAsset } = useProgramFormStore()
  const [emptyForm, setEmptyForm] = useState(EMPTY_ASSET)
  const form = assets[program.id] ?? emptyForm

  const change = (changes: Partial<AssetDraft>): void =>
    setAsset(program.id, { ...form, ...changes })

  const handleAdd = (): void => {
    const { type, identifier, isInScope, description } = form
    addAsset.mutate(
      {
        programId: program.id,
        data: {
          asset_type: type,
          identifier,
          in_scope: isInScope,
          description: description || undefined,
        },
      },
      { onSuccess: () => setEmptyForm({ ...EMPTY_ASSET, type, isInScope }) }
    )
  }

  const handleDelete = (assetId: string): void => {
    deleteAsset.mutate({ programId: program.id, assetId })
  }

  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <h2 className={styles.sectionTitle}>Assets (Scope)</h2>
        <button
          type="button"
          onClick={() => change({ isOpen: !form.isOpen })}
          className={styles.addBtn}
        >
          {form.isOpen ? 'Cancel' : 'Add Asset'}
        </button>
      </div>

      {form.isOpen && (
        <div className={styles.addForm}>
          <div className={styles.row}>
            <label className={styles.field}>
              <span className={styles.label}>Type</span>
              <select
                value={form.type}
                onChange={(e) => change({ type: e.target.value as AssetType })}
                className={styles.select}
              >
                {Object.entries(ASSET_TYPE_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label className={styles.field}>
              <span className={styles.label}>Identifier</span>
              <input
                type="text"
                value={form.identifier}
                onChange={(e) => change({ identifier: e.target.value })}
                className={styles.input}
                placeholder="*.example.com"
                maxLength={ASSET_CONSTRAINTS.IDENTIFIER_MAX_LENGTH}
              />
            </label>
          </div>
          <div className={styles.row}>
            <div className={styles.field}>
              <label className={styles.checkLabel}>
                <input
                  type="checkbox"
                  checked={form.isInScope}
                  onChange={(e) => change({ isInScope: e.target.checked })}
                />
                In Scope
              </label>
            </div>
          </div>
          <label className={styles.field}>
            <span className={styles.label}>Description (optional)</span>
            <input
              type="text"
              value={form.description}
              onChange={(e) => change({ description: e.target.value })}
              className={styles.input}
              maxLength={ASSET_CONSTRAINTS.DESCRIPTION_MAX_LENGTH}
            />
          </label>
          {mayBeStored(addAsset.error) && (
            <Notice>
              The asset may have been added anyway. Look at the list below before
              you add it again.
            </Notice>
          )}
          <button
            type="button"
            onClick={handleAdd}
            className={styles.saveBtn}
            disabled={addAsset.isPending || !form.identifier.trim()}
          >
            {addAsset.isPending ? 'Adding...' : 'Add Asset'}
          </button>
        </div>
      )}

      <div className={styles.assetList}>
        {program.assets.length === 0 ? (
          <p className={styles.emptyText}>No assets defined</p>
        ) : (
          program.assets.map((asset: Asset) => (
            <div key={asset.id} className={styles.assetItem}>
              <div className={styles.assetInfo}>
                <span className={styles.assetType}>
                  {ASSET_TYPE_LABELS[asset.asset_type]}
                </span>
                <span className={styles.assetId}>{asset.identifier}</span>
                <span
                  className={styles.scopeBadge}
                  data-scope={asset.in_scope ? 'in' : 'out'}
                >
                  {asset.in_scope ? 'In Scope' : 'Out of Scope'}
                </span>
                {asset.description && (
                  <span className={styles.assetDescription}>
                    {asset.description}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => handleDelete(asset.id)}
                className={styles.deleteBtn}
              >
                Delete
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  )
}

type RewardField = `${Severity}.${'min' | 'max'}`
type RewardTexts = Record<RewardField, string>

interface Reward {
  severity: Severity
  min: string
  max: string
}

interface RewardProblem {
  field: 'min' | 'max'
  message: string
}

function toRewardTexts(tiers: RewardTierCreate[]): RewardTexts {
  const texts = Object.values(Severity).flatMap((severity) => {
    const tier = tiers.find((t) => t.severity === severity)
    return [
      [`${severity}.min`, moneyText(tier?.min_bounty ?? null)],
      [`${severity}.max`, moneyText(tier?.max_bounty ?? null)],
    ]
  })
  return Object.fromEntries(texts)
}

function getRewardLabel(field: RewardField): string {
  const [severity, bound] = field.split('.')
  const label = SEVERITY_LABELS[severity as Severity]
  return `${label} ${bound === 'min' ? 'minimum' : 'maximum'}`
}

function findProblem(reward: Reward): RewardProblem | undefined {
  const min = parseMoney(reward.min)
  const max = parseMoney(reward.max)

  if (min === undefined) return { field: 'min', message: MONEY_HINT }
  if (max === undefined) return { field: 'max', message: MONEY_HINT }
  if (min === null) return undefined
  if (max === null) {
    return { field: 'max', message: 'A minimum needs a maximum' }
  }
  if (max < min) {
    return { field: 'max', message: 'The maximum is below the minimum' }
  }
  return undefined
}

interface RewardRowProps {
  reward: Reward
  problem: RewardProblem | undefined
  onChange: (changes: Partial<RewardTexts>) => void
}

function RewardRow({
  reward,
  problem,
  onChange,
}: RewardRowProps): React.ReactElement {
  const errorId = useId()
  const minField: RewardField = `${reward.severity}.min`
  const maxField: RewardField = `${reward.severity}.max`

  return (
    <div className={styles.rewardRow}>
      <span className={styles.severityLabel}>
        {SEVERITY_LABELS[reward.severity]}
      </span>
      <div className={styles.rewardFields}>
        <div className={styles.rewardInputs}>
          <span className={styles.currency}>$</span>
          <input
            type="text"
            inputMode="decimal"
            value={reward.min}
            onChange={(e) => onChange({ [minField]: e.target.value })}
            className={styles.rewardInput}
            placeholder="Min"
            aria-label={getRewardLabel(minField)}
            aria-invalid={problem?.field === 'min'}
            aria-describedby={problem && errorId}
          />
          <span className={styles.rewardSep}>-</span>
          <span className={styles.currency}>$</span>
          <input
            type="text"
            inputMode="decimal"
            value={reward.max}
            onChange={(e) => onChange({ [maxField]: e.target.value })}
            className={styles.rewardInput}
            placeholder="Max"
            aria-label={getRewardLabel(maxField)}
            aria-invalid={problem?.field === 'max'}
            aria-describedby={problem && errorId}
          />
        </div>
        <FieldError id={errorId} message={problem?.message} />
      </div>
    </div>
  )
}

function RewardsSection({
  program,
  loadedAt,
}: ProgramFormProps): React.ReactElement {
  const setRewardTiers = useSetRewardTiers()
  const [edits, setEdits] = useState<Edits<RewardTexts>>({})
  const [hasTriedToSave, setHasTriedToSave] = useState(false)

  const { values, overtaken, edit, send } = useEdits({
    saved: toRewardTexts(program.reward_tiers),
    loadedAt,
    edits,
    changeEdits: setEdits,
  })
  const replaced = fieldsOf(overtaken)
  const rewards = Object.values(Severity).map((severity) => ({
    severity,
    min: values[`${severity}.min`],
    max: values[`${severity}.max`],
  }))

  const handleSave = async (): Promise<void> => {
    setHasTriedToSave(true)
    if (rewards.some((reward) => findProblem(reward) !== undefined)) return

    const tiers = rewards.flatMap(({ severity, min, max }) => {
      const maxBounty = parseMoney(max)
      return typeof maxBounty === 'number'
        ? [{ severity, min_bounty: parseMoney(min) ?? 0, max_bounty: maxBounty }]
        : []
    })
    const answer = setRewardTiers.mutateAsync({ programId: program.id, tiers })
    const isSaved = await send(toRewardTexts(tiers), answer, replaced)
    if (isSaved) setHasTriedToSave(false)
  }

  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <h2 className={styles.sectionTitle}>Reward Tiers</h2>
      </div>
      <div className={styles.rewardGrid}>
        {rewards.map((reward) => (
          <RewardRow
            key={reward.severity}
            reward={reward}
            problem={hasTriedToSave ? findProblem(reward) : undefined}
            onChange={edit}
          />
        ))}
        <OvertakenFields labels={replaced.map(getRewardLabel)} />
      </div>
      <button
        type="button"
        onClick={handleSave}
        className={styles.saveBtn}
        disabled={setRewardTiers.isPending}
      >
        {setRewardTiers.isPending ? 'Saving...' : 'Save Rewards'}
      </button>
    </div>
  )
}

function DeleteSection({
  program,
}: {
  program: ProgramDetail
}): React.ReactElement {
  const navigate = useNavigate()
  const deleteProgram = useDeleteProgram()

  const handleDelete = (): void => {
    if (
      !confirm(
        `Delete "${program.name}" and all reports to it? This cannot be undone.`
      )
    ) {
      return
    }

    deleteProgram.mutate(program.id, {
      onSuccess: () => navigate(ROUTES.COMPANY.PROGRAMS, { replace: true }),
    })
  }

  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <h2 className={styles.sectionTitle}>Delete Program</h2>
        <button
          type="button"
          onClick={handleDelete}
          className={styles.deleteProgramBtn}
          disabled={deleteProgram.isPending}
        >
          {deleteProgram.isPending ? 'Deleting...' : 'Delete Program'}
        </button>
      </div>
      <p className={styles.deleteText}>
        All reports to the program are deleted with it. A program with the status
        Closed gets no new reports and keeps the old ones.
      </p>
    </div>
  )
}

export function Component(): React.ReactElement {
  const { slug } = useParams<{ slug: string }>()
  const {
    data: program,
    dataUpdatedAt: loadedAt,
    error,
    refetch,
  } = useProgram(slug ?? '')

  if (!program) {
    return (
      <div className={styles.page}>
        <div className={styles.container}>
          {error ? (
            <LoadError subject="program" error={error} onRetry={refetch} />
          ) : (
            <div className={styles.loading}>Loading program...</div>
          )}
        </div>
      </div>
    )
  }

  return (
    <div key={program.id} className={styles.page}>
      <div className={styles.container}>
        <div className={styles.header}>
          <Link to={ROUTES.COMPANY.PROGRAMS} className={styles.backLink}>
            Back to My Programs
          </Link>
          <h1 className={styles.title}>Edit: {program.name}</h1>
        </div>

        <ProgramDetails program={program} loadedAt={loadedAt} />
        <AssetsSection program={program} />
        <RewardsSection program={program} loadedAt={loadedAt} />
        <DeleteSection program={program} />
      </div>
    </div>
  )
}

Component.displayName = 'EditProgram'
