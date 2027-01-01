// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Landing page, with the form for a new token and then the result
//
// The form has sections for the type, the memo and the alert channel. Another
// one follows for slowredirect and envfile, which have settings of their own,
// and one for Turnstile if there is a site key. An error stands below its field,
// and one that belongs to none above the button. Cloudflare takes the result of
// a human check only once, so the check starts again if the backend refuses it.
// Once a token is created, the result takes the place of the form.
//
// Key components:
//   Component - The page, under the name that React Router looks for
//
// Connects to:
//   routers.tsx - loads it for /
//   form-state.ts - checks the form and has the errors by field
//   type-picker.tsx, result.tsx, copy.ts - the cards, the result and the texts
//   useTokenTypes.ts, useCreateToken.ts - load the types and create the token
//   index.tsx (turnstile) - the human check
// ===================

import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import {
  type CreateTokenResponse,
  type EnvfileIncludeKey,
  envfileIncludeKeySchema,
  type TokenType,
  type TypeDescriptor,
  useCreateToken,
  useTokenTypes,
} from '@/api'
import {
  Button,
  Halftone,
  Strip,
  StripItem,
  TextareaField,
  TextField,
} from '@/components'
import { ApiError, ApiErrorCode } from '@/core/api'
import { getTurnstileSiteKey, Turnstile } from '@/core/turnstile'
import { PAGE_COPY } from './copy'
import {
  DEFAULT_FILENAME,
  type FieldErrors,
  type FormState,
  INITIAL_FORM,
  refusalOf,
  validateForm,
} from './form-state'
import styles from './landing.module.scss'
import { ResultView } from './result'
import { TypePicker } from './type-picker'

const ENVFILE_KEYS = envfileIncludeKeySchema.options

export function Component(): React.ReactElement {
  const typesQuery = useTokenTypes()
  const createMutation = useCreateToken()
  const [form, setForm] = useState<FormState>(INITIAL_FORM)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [created, setCreated] = useState<CreateTokenResponse | null>(null)
  const [refusedChecks, setRefusedChecks] = useState(0)
  const turnstileSiteKey = useMemo(() => getTurnstileSiteKey(), [])

  function patchForm(next: Partial<FormState>): void {
    setForm((prev) => ({ ...prev, ...next }))
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    const result = validateForm(form)
    setErrors(result.errors)
    if (result.payload === null) {
      toast.error('Some fields need attention')
      return
    }
    createMutation.mutate(result.payload, {
      onSuccess: (data) => {
        setCreated(data)
        toast.success('Specimen released')
      },
      onError: (error) => {
        setErrors(refusalOf(error))
        if (isRefusedCheck(error)) {
          setRefusedChecks((count) => count + 1)
        }
      },
    })
  }

  function handleAnother(): void {
    setCreated(null)
    setErrors({})
    setForm((prev) => ({ ...prev, memo: '', filename: '' }))
  }

  return (
    <div className={styles.page}>
      <Strip>
        <StripItem label={PAGE_COPY.STRIP_FIELD_STATION}>canary</StripItem>
        <StripItem label={PAGE_COPY.STRIP_VOLUME}>2026·05</StripItem>
        <StripItem label={PAGE_COPY.STRIP_ISSUE} inverted>
          {created ? 'DOSSIER' : 'INTAKE'}
        </StripItem>
      </Strip>

      <header className={styles.hero}>
        <h1 className={styles.headline}>{PAGE_COPY.HEADLINE}</h1>
        <p className={styles.latin}>{PAGE_COPY.HEADLINE_LATIN}</p>
        <p className={styles.purpose}>{PAGE_COPY.HEADLINE_PURPOSE}</p>
      </header>

      <Halftone density="sparse" height={18} />

      <main className={styles.main}>
        {created ? (
          <ResultView
            data={created}
            onAnother={handleAnother}
            filenameFallback={DEFAULT_FILENAME[form.type] ?? ''}
          />
        ) : (
          <FormView
            form={form}
            errors={errors}
            descriptors={typesQuery.data ?? []}
            descriptorsLoading={typesQuery.isFetching}
            turnstileSiteKey={turnstileSiteKey}
            refusedChecks={refusedChecks}
            submitting={createMutation.isPending}
            onChange={patchForm}
            onReload={() => typesQuery.refetch()}
            onSubmit={handleSubmit}
          />
        )}
      </main>

      <Strip align="left" border="top">
        <StripItem label="ROUTING">cloudflare tunnel</StripItem>
        <StripItem label="ALERTS">telegram / webhook</StripItem>
        <StripItem label="LICENSE">©AngelaMos 2026</StripItem>
      </Strip>
    </div>
  )
}

Component.displayName = 'Landing'

function isRefusedCheck(error: Error): boolean {
  return error instanceof ApiError && error.code === ApiErrorCode.TURNSTILE_FAILED
}

type FormViewProps = {
  form: FormState
  errors: FieldErrors
  descriptors: TypeDescriptor[]
  descriptorsLoading: boolean
  turnstileSiteKey: string | null
  refusedChecks: number
  submitting: boolean
  onChange: (next: Partial<FormState>) => void
  onReload: () => void
  onSubmit: (event: React.FormEvent<HTMLFormElement>) => void
}

function FormView({
  form,
  errors,
  descriptors,
  descriptorsLoading,
  turnstileSiteKey,
  refusedChecks,
  submitting,
  onChange,
  onReload,
  onSubmit,
}: FormViewProps): React.ReactElement {
  const showTypeMetadata = form.type === 'slowredirect' || form.type === 'envfile'
  return (
    <form className={styles.form} onSubmit={onSubmit} noValidate>
      <SpeciesSection
        form={form}
        errors={errors}
        descriptors={descriptors}
        descriptorsLoading={descriptorsLoading}
        onChange={onChange}
        onReload={onReload}
      />
      <AnnotateSection form={form} errors={errors} onChange={onChange} />
      <RouteSection form={form} errors={errors} onChange={onChange} />
      {showTypeMetadata ? (
        <ConfigSection form={form} errors={errors} onChange={onChange} />
      ) : null}
      {turnstileSiteKey ? (
        <VerifySection key={refusedChecks} siteKey={turnstileSiteKey} />
      ) : null}
      {errors.form ? (
        <p className={styles.errorBlock} role="alert">
          {errors.form}
        </p>
      ) : null}
      <SubmitFooter submitting={submitting} />
    </form>
  )
}

type SectionPropsBase = {
  form: FormState
  errors: FieldErrors
  onChange: (next: Partial<FormState>) => void
}

type SpeciesSectionProps = SectionPropsBase & {
  descriptors: TypeDescriptor[]
  descriptorsLoading: boolean
  onReload: () => void
}

function SpeciesSection({
  form,
  errors,
  descriptors,
  descriptorsLoading,
  onChange,
  onReload,
}: SpeciesSectionProps): React.ReactElement {
  return (
    <Section
      index={PAGE_COPY.SECTION_01_INDEX}
      title={PAGE_COPY.SECTION_01_TITLE}
      body={PAGE_COPY.SECTION_01_BODY}
    >
      {descriptors.length > 0 ? (
        <TypePicker
          descriptors={descriptors}
          value={form.type}
          onChange={(t) => onChange({ type: t })}
          invalid={errors.type !== undefined}
        />
      ) : descriptorsLoading ? (
        <p className={styles.statusBlock}>Loading species catalog…</p>
      ) : (
        <Failure onRetry={onReload}>{PAGE_COPY.CATALOG_ERROR}</Failure>
      )}
      {errors.type ? (
        <p className={styles.fieldError} role="alert">
          {errors.type}
        </p>
      ) : null}
    </Section>
  )
}

function AnnotateSection({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  return (
    <Section
      index={PAGE_COPY.SECTION_02_INDEX}
      title={PAGE_COPY.SECTION_02_TITLE}
      body={PAGE_COPY.SECTION_02_BODY}
    >
      <TextareaField
        index="A"
        label="MEMO"
        name="memo"
        value={form.memo}
        maxLength={256}
        placeholder="Q4 bonuses spreadsheet on file-server"
        onChange={(e) => onChange({ memo: e.target.value })}
        error={errors.memo}
        hint={`${form.memo.length} / 256 characters`}
      />
      {form.type in DEFAULT_FILENAME ? (
        <FilenameField form={form} errors={errors} onChange={onChange} />
      ) : null}
    </Section>
  )
}

function FilenameField({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  return (
    <TextField
      index="B"
      label="FILENAME (OPTIONAL)"
      name="filename"
      value={form.filename}
      maxLength={128}
      placeholder={DEFAULT_FILENAME[form.type]}
      onChange={(e) => onChange({ filename: e.target.value })}
      error={errors.filename}
      hint="What the bait file will be called when it lands somewhere it shouldn't."
    />
  )
}

function RouteSection({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  return (
    <Section
      index={PAGE_COPY.SECTION_03_INDEX}
      title={PAGE_COPY.SECTION_03_TITLE}
      body={PAGE_COPY.SECTION_03_BODY}
    >
      <ChannelToggle
        value={form.alertChannel}
        onChange={(c) => onChange({ alertChannel: c })}
      />
      {form.alertChannel === 'telegram' ? (
        <TelegramFields form={form} errors={errors} onChange={onChange} />
      ) : (
        <WebhookField form={form} errors={errors} onChange={onChange} />
      )}
    </Section>
  )
}

function TelegramFields({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  return (
    <div className={styles.subgrid}>
      <TextField
        index="A"
        label="BOT TOKEN"
        name="telegram_bot"
        value={form.telegramBot}
        placeholder="123456789:ABCdefGHIjklMNO..."
        onChange={(e) => onChange({ telegramBot: e.target.value })}
        error={errors.telegram_bot}
      />
      <TextField
        index="B"
        label="CHAT ID"
        name="telegram_chat"
        value={form.telegramChat}
        placeholder="-1001234567890"
        onChange={(e) => onChange({ telegramChat: e.target.value })}
        error={errors.telegram_chat}
      />
    </div>
  )
}

function WebhookField({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  return (
    <TextField
      index="A"
      label="WEBHOOK URL"
      name="webhook_url"
      type="url"
      value={form.webhookUrl}
      placeholder="https://hooks.example.com/canary"
      onChange={(e) => onChange({ webhookUrl: e.target.value })}
      error={errors.webhook_url}
      hint="We POST the alert envelope JSON. Optionally HMAC-signed if the server has WEBHOOK_HMAC_SECRET set."
    />
  )
}

function ConfigSection({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  const body =
    form.type === 'slowredirect'
      ? 'Visitors will be fingerprinted, then redirected here.'
      : 'Bait credentials to ship alongside the disguised canary URL.'
  return (
    <Section
      index={PAGE_COPY.SECTION_04_INDEX}
      title={descriptorTitle(form.type)}
      body={body}
    >
      {form.type === 'slowredirect' ? (
        <SlowRedirectField form={form} errors={errors} onChange={onChange} />
      ) : (
        <IncludeKeysPicker
          value={form.envfileIncludeKeys}
          onChange={(k) => onChange({ envfileIncludeKeys: k })}
          error={errors['metadata.include_keys']}
        />
      )}
    </Section>
  )
}

function SlowRedirectField({
  form,
  errors,
  onChange,
}: SectionPropsBase): React.ReactElement {
  return (
    <TextField
      index="A"
      label="DESTINATION URL"
      name="metadata_destination_url"
      type="url"
      value={form.slowredirectDestination}
      placeholder="https://example.com/landing"
      onChange={(e) => onChange({ slowredirectDestination: e.target.value })}
      error={errors['metadata.destination_url']}
    />
  )
}

function VerifySection({ siteKey }: { siteKey: string }): React.ReactElement {
  return (
    <Section
      index={PAGE_COPY.SECTION_05_INDEX}
      title="VERIFY"
      body={PAGE_COPY.SECTION_05_BODY}
    >
      <Turnstile
        siteKey={siteKey}
        className={styles.turnstile}
        renderFailure={(retry) => (
          <Failure onRetry={retry}>{PAGE_COPY.VERIFY_ERROR}</Failure>
        )}
      />
    </Section>
  )
}

function Failure({
  onRetry,
  children,
}: React.PropsWithChildren<{ onRetry: () => void }>): React.ReactElement {
  return (
    <div className={styles.failure} role="alert">
      <p>{children}</p>
      <Button variant="ghost" size="sm" onClick={onRetry}>
        {PAGE_COPY.RETRY_LABEL}
      </Button>
    </div>
  )
}

function SubmitFooter({
  submitting,
}: {
  submitting: boolean
}): React.ReactElement {
  return (
    <div className={styles.submitRow}>
      <p className={styles.submitNote}>{PAGE_COPY.SUBMIT_NOTE}</p>
      <Button type="submit" size="lg" busy={submitting}>
        {PAGE_COPY.SUBMIT_LABEL}
      </Button>
    </div>
  )
}

type SectionProps = React.PropsWithChildren<{
  index: string
  title: string
  body: string
}>

function Section({
  index,
  title,
  body,
  children,
}: SectionProps): React.ReactElement {
  return (
    <section className={styles.section}>
      <header className={styles.sectionHead}>
        <span className={styles.sectionIndex}>{index}</span>
        <span className={styles.sectionRule} aria-hidden="true" />
      </header>
      <h2 className={styles.sectionTitle}>{title}</h2>
      <p className={styles.sectionBody}>{body}</p>
      <div className={styles.sectionContent}>{children}</div>
    </section>
  )
}

type ChannelToggleProps = {
  value: 'telegram' | 'webhook'
  onChange: (next: 'telegram' | 'webhook') => void
}

function ChannelToggle({
  value,
  onChange,
}: ChannelToggleProps): React.ReactElement {
  return (
    <fieldset className={styles.channelToggle}>
      <legend className={styles.srOnly}>Alert channel</legend>
      <ChannelOption
        name="alert-channel"
        value="telegram"
        active={value === 'telegram'}
        onChange={() => onChange('telegram')}
        label="Telegram"
        note="message lands in a chat"
      />
      <ChannelOption
        name="alert-channel"
        value="webhook"
        active={value === 'webhook'}
        onChange={() => onChange('webhook')}
        label="Webhook"
        note="JSON POST to your URL"
      />
    </fieldset>
  )
}

function ChannelOption({
  name,
  value,
  active,
  onChange,
  label,
  note,
}: {
  name: string
  value: string
  active: boolean
  onChange: () => void
  label: string
  note: string
}): React.ReactElement {
  return (
    <label className={styles.channelOption} data-active={active}>
      <input
        className={styles.srOnly}
        type="radio"
        name={name}
        value={value}
        checked={active}
        onChange={onChange}
      />
      <span className={styles.channelLabel}>{label}</span>
      <span className={styles.channelNote}>{note}</span>
    </label>
  )
}

type IncludeKeysPickerProps = {
  value: EnvfileIncludeKey[]
  onChange: (next: EnvfileIncludeKey[]) => void
  error?: string
}

function IncludeKeysPicker({
  value,
  onChange,
  error,
}: IncludeKeysPickerProps): React.ReactElement {
  function toggle(key: EnvfileIncludeKey): void {
    if (value.includes(key)) {
      onChange(value.filter((k) => k !== key))
    } else {
      onChange([...value, key])
    }
  }
  return (
    <>
      <fieldset className={styles.keyGrid} data-invalid={error !== undefined}>
        <legend className={styles.srOnly}>Include keys</legend>
        {ENVFILE_KEYS.map((key) => {
          const checked = value.includes(key)
          return (
            <label key={key} className={styles.keyChip} data-selected={checked}>
              <input
                className={styles.srOnly}
                type="checkbox"
                name="envfile-keys"
                value={key}
                checked={checked}
                onChange={() => toggle(key)}
              />
              <span className={styles.keyName}>{key}</span>
            </label>
          )
        })}
      </fieldset>
      {error ? (
        <p className={styles.fieldError} role="alert">
          {error}
        </p>
      ) : null}
    </>
  )
}

function descriptorTitle(type: TokenType | ''): string {
  if (type === 'slowredirect') {
    return 'SLOWREDIRECT CONFIG'
  }
  if (type === 'envfile') {
    return 'ENVFILE CONFIG'
  }
  return 'CONFIG'
}
